// Copyright (c) KylinSoft Corporation.
// SPDX-License-Identifier: LGPL-2.1-or-later

#include <byteswap.h>
#include <elf.h>
#include <string.h>

#include "platform.h" // IWYU pragma: associated

/*
 * The LoongArch ELF psABI specification can be found at:
 * https://github.com/loongson/la-abi-specs
 *
 * The relocation types below were added to <elf.h> in glibc 2.36 / binutils
 * 2.38. Define the ones we need as a fallback for older toolchains. The numeric
 * values are stable parts of the psABI.
 */
#ifndef R_LARCH_NONE
#define R_LARCH_NONE 0
#endif
#ifndef R_LARCH_32
#define R_LARCH_32 1
#endif
#ifndef R_LARCH_64
#define R_LARCH_64 2
#endif
#ifndef R_LARCH_ADD8
#define R_LARCH_ADD8 47
#endif
#ifndef R_LARCH_SUB8
#define R_LARCH_SUB8 48
#endif
#ifndef R_LARCH_ADD16
#define R_LARCH_ADD16 49
#endif
#ifndef R_LARCH_SUB16
#define R_LARCH_SUB16 50
#endif
#ifndef R_LARCH_ADD32
#define R_LARCH_ADD32 53
#endif
#ifndef R_LARCH_SUB32
#define R_LARCH_SUB32 54
#endif
#ifndef R_LARCH_ADD64
#define R_LARCH_ADD64 55
#endif
#ifndef R_LARCH_SUB64
#define R_LARCH_SUB64 56
#endif
#ifndef R_LARCH_ADD6
#define R_LARCH_ADD6 105
#endif
#ifndef R_LARCH_SUB6
#define R_LARCH_SUB6 106
#endif

// LoongArch only uses ElfN_Rela (explicit addend) relocations.
static struct drgn_error drgn_invalid_rel = {
	.code = DRGN_ERROR_OTHER,
	.message = "invalid relocation type for SHT_REL",
};

static struct drgn_error *
apply_elf_reloc_loongarch(const struct drgn_relocating_section *relocating,
			  uint64_t r_offset, uint32_t r_type,
			  const int64_t *r_addend, uint64_t sym_value)
{
	switch (r_type) {
	case R_LARCH_NONE:
		return NULL;
	case R_LARCH_32:
		return drgn_reloc_add32(relocating, r_offset, r_addend,
					sym_value);
	case R_LARCH_64:
		return drgn_reloc_add64(relocating, r_offset, r_addend,
					sym_value);
	// ADD/SUB relocations compute a label difference in place: ADD adds the
	// symbol value, a paired SUB subtracts the other label's symbol value.
#define CASE_R_LARCH_ADD_SUB(bits)						\
	case R_LARCH_ADD##bits: {						\
		if (!r_addend)							\
			return &drgn_invalid_rel;				\
		uint##bits##_t value;						\
		if (r_offset > relocating->buf_size ||				\
		    relocating->buf_size - r_offset < sizeof(value))		\
			return &drgn_invalid_relocation_offset;			\
		memcpy(&value, relocating->buf + r_offset, sizeof(value));	\
		if (relocating->bswap)						\
			value = bswap_##bits(value);				\
		value += sym_value + *r_addend;					\
		if (relocating->bswap)						\
			value = bswap_##bits(value);				\
		memcpy(relocating->buf + r_offset, &value, sizeof(value));	\
		return NULL;							\
	}									\
	case R_LARCH_SUB##bits: {						\
		if (!r_addend)							\
			return &drgn_invalid_rel;				\
		uint##bits##_t value;						\
		if (r_offset > relocating->buf_size ||				\
		    relocating->buf_size - r_offset < sizeof(value))		\
			return &drgn_invalid_relocation_offset;			\
		memcpy(&value, relocating->buf + r_offset, sizeof(value));	\
		if (relocating->bswap)						\
			value = bswap_##bits(value);				\
		value -= sym_value + *r_addend;					\
		if (relocating->bswap)						\
			value = bswap_##bits(value);				\
		memcpy(relocating->buf + r_offset, &value, sizeof(value));	\
		return NULL;							\
	}
#define bswap_8(x) (x)
	CASE_R_LARCH_ADD_SUB(8)
#undef bswap_8
	CASE_R_LARCH_ADD_SUB(16)
	CASE_R_LARCH_ADD_SUB(32)
	CASE_R_LARCH_ADD_SUB(64)
#undef CASE_R_LARCH_ADD_SUB
	case R_LARCH_ADD6: {
		if (!r_addend)
			return &drgn_invalid_rel;
		uint8_t value;
		if (r_offset > relocating->buf_size ||
		    relocating->buf_size - r_offset < sizeof(value))
			return &drgn_invalid_relocation_offset;
		memcpy(&value, relocating->buf + r_offset, sizeof(value));
		value = ((value & 0xc0) |
			 (((value & 0x3f) + (sym_value + *r_addend)) & 0x3f));
		memcpy(relocating->buf + r_offset, &value, sizeof(value));
		return NULL;
	}
	case R_LARCH_SUB6: {
		if (!r_addend)
			return &drgn_invalid_rel;
		uint8_t value;
		if (r_offset > relocating->buf_size ||
		    relocating->buf_size - r_offset < sizeof(value))
			return &drgn_invalid_relocation_offset;
		memcpy(&value, relocating->buf + r_offset, sizeof(value));
		value = ((value & 0xc0) |
			 (((value & 0x3f) - (sym_value + *r_addend)) & 0x3f));
		memcpy(relocating->buf + r_offset, &value, sizeof(value));
		return NULL;
	}
	// TODO: R_LARCH_ADD_ULEB128 (107) / R_LARCH_SUB_ULEB128 (108) appear in
	// newer DWARF sections (e.g. .debug_rnglists, .eh_frame). They modify a
	// variable-length ULEB128 field in place and need dedicated handling
	// rather than a fixed-width drgn_reloc_addN().
	//
	// Instruction-field relocations (R_LARCH_B16/B21/B26,
	// R_LARCH_*_HI20/LO12, R_LARCH_PCALA_*, etc.) only appear in executable
	// sections, not in the debug info that drgn relocates, so they are
	// intentionally not handled here.
	default:
		return DRGN_UNKNOWN_RELOCATION_TYPE(r_type);
	}
}

const struct drgn_architecture_info arch_info_loongarch64 = {
	.name = "LoongArch64",
	.arch = DRGN_ARCH_LOONGARCH64,
	.default_flags = (DRGN_PLATFORM_IS_64_BIT |
			  DRGN_PLATFORM_IS_LITTLE_ENDIAN),
	.scalar_alignment = { 1, 2, 4, 8, 16 },
	.register_by_name = drgn_register_by_name_unknown,
	.apply_elf_reloc = apply_elf_reloc_loongarch,
};
