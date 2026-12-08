#include "ntfs/name.h"

#include "ntfs/endian.h"

#include <string.h>

void ntfs_upcase_init_default(ntfs_upcase_t *upcase) {
    if (upcase == NULL) {
        return;
    }
    for (uint32_t i = 0; i < NTFS_UPCASE_LEN; ++i) {
        upcase->map[i] = (uint16_t)i;
    }

    /* Basic Latin: 'a'..'z' -> 'A'..'Z' */
    for (uint32_t c = 0x0061u; c <= 0x007Au; ++c) {
        upcase->map[c] = (uint16_t)(c - 0x20u);
    }

    /* Latin-1 Supplement */
    for (uint32_t c = 0x00E0u; c <= 0x00F6u; ++c) {
        upcase->map[c] = (uint16_t)(c - 0x20u);
    }
    for (uint32_t c = 0x00F8u; c <= 0x00FEu; ++c) {
        upcase->map[c] = (uint16_t)(c - 0x20u);
    }
    upcase->map[0x00FFu] = 0x0178u;

    /* Latin Extended-A */
    for (uint32_t c = 0x0101u; c <= 0x012Fu; c += 2u) {
        upcase->map[c] = (uint16_t)(c - 1u);
    }
    for (uint32_t c = 0x0133u; c <= 0x0137u; c += 2u) {
        upcase->map[c] = (uint16_t)(c - 1u);
    }
    for (uint32_t c = 0x013Au; c <= 0x0148u; c += 2u) {
        upcase->map[c] = (uint16_t)(c - 1u);
    }
    for (uint32_t c = 0x014Bu; c <= 0x0177u; c += 2u) {
        upcase->map[c] = (uint16_t)(c - 1u);
    }
    for (uint32_t c = 0x017Au; c <= 0x017Eu; c += 2u) {
        upcase->map[c] = (uint16_t)(c - 1u);
    }

    /* Greek and Coptic */
    upcase->map[0x03ACu] = 0x0386u;
    upcase->map[0x03ADu] = 0x0388u;
    upcase->map[0x03AEu] = 0x0389u;
    upcase->map[0x03AFu] = 0x038Au;
    for (uint32_t c = 0x03B1u; c <= 0x03C1u; ++c) {
        upcase->map[c] = (uint16_t)(c - 0x20u);
    }
    upcase->map[0x03C2u] = 0x03A3u;
    for (uint32_t c = 0x03C3u; c <= 0x03CBu; ++c) {
        upcase->map[c] = (uint16_t)(c - 0x20u);
    }
    upcase->map[0x03CCu] = 0x038Cu;
    upcase->map[0x03CDu] = 0x038Eu;
    upcase->map[0x03CEu] = 0x038Fu;

    /* Cyrillic */
    for (uint32_t c = 0x0430u; c <= 0x044Fu; ++c) {
        upcase->map[c] = (uint16_t)(c - 0x20u);
    }
    for (uint32_t c = 0x0450u; c <= 0x045Fu; ++c) {
        upcase->map[c] = (uint16_t)(c - 0x50u);
    }

    /* Fullwidth Latin */
    for (uint32_t c = 0xFF41u; c <= 0xFF5Au; ++c) {
        upcase->map[c] = (uint16_t)(c - 0x20u);
    }
}

ntfs_err_t ntfs_upcase_load(const uint8_t *raw, size_t len, ntfs_upcase_t *out) {
    if (raw == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (len != NTFS_UPCASE_BYTES) {
        return NTFS_ERR_CORRUPT;
    }
    for (size_t i = 0; i < NTFS_UPCASE_LEN; ++i) {
        out->map[i] = ntfs_le16(raw + i * 2u);
    }
    return NTFS_OK;
}

void ntfs_upcase_serialize(const ntfs_upcase_t *upcase, uint8_t *out_raw) {
    if (upcase == NULL || out_raw == NULL) {
        return;
    }
    for (size_t i = 0; i < NTFS_UPCASE_LEN; ++i) {
        ntfs_put_le16(out_raw + i * 2u, upcase->map[i]);
    }
}

bool ntfs_upcase_is_sane(const ntfs_upcase_t *upcase) {
    if (upcase == NULL) {
        return false;
    }
    if (upcase->map[0] != 0u) {
        return false;
    }
    for (uint16_t c = 'a'; c <= 'z'; ++c) {
        if (upcase->map[c] != (uint16_t)(c - 0x20u)) {
            return false;
        }
    }
    for (uint16_t c = 'A'; c <= 'Z'; ++c) {
        if (upcase->map[c] != c) {
            return false;
        }
    }
    for (uint16_t c = '0'; c <= '9'; ++c) {
        if (upcase->map[c] != c) {
            return false;
        }
    }
    return true;
}

static uint16_t upcase_char(const ntfs_upcase_t *upcase, uint16_t c) {
    if (upcase != NULL) {
        return upcase->map[c];
    }
    if (c >= 'a' && c <= 'z') {
        return (uint16_t)(c - 0x20u);
    }
    return c;
}

ntfs_err_t ntfs_utf16le_to_utf8(const uint8_t *src, size_t src_chars,
                                char *dst, size_t dst_cap, size_t *out_len) {
    if ((src == NULL && src_chars > 0) || (dst == NULL && out_len == NULL)) {
        return NTFS_ERR_INVAL;
    }

    size_t pos = 0;
    for (size_t i = 0; i < src_chars; ++i) {
        uint16_t u = ntfs_le16(src + i * 2u);
        uint32_t cp = u;

        if (u >= 0xD800u && u <= 0xDBFFu && (i + 1u) < src_chars) {
            uint16_t u2 = ntfs_le16(src + (i + 1u) * 2u);
            if (u2 >= 0xDC00u && u2 <= 0xDFFFu) {
                cp = 0x10000u + (((uint32_t)(u - 0xD800u) << 10u) | (uint32_t)(u2 - 0xDC00u));
                i++;
            }
        }

        uint8_t tmp[4];
        size_t n = 0;
        if (cp < 0x80u) {
            tmp[0] = (uint8_t)cp;
            n = 1u;
        } else if (cp < 0x800u) {
            tmp[0] = (uint8_t)(0xC0u | (cp >> 6u));
            tmp[1] = (uint8_t)(0x80u | (cp & 0x3Fu));
            n = 2u;
        } else if (cp < 0x10000u) {
            /* Also encodes unpaired surrogates (WTF-8 safe) */
            tmp[0] = (uint8_t)(0xE0u | (cp >> 12u));
            tmp[1] = (uint8_t)(0x80u | ((cp >> 6u) & 0x3Fu));
            tmp[2] = (uint8_t)(0x80u | (cp & 0x3Fu));
            n = 3u;
        } else {
            tmp[0] = (uint8_t)(0xF0u | (cp >> 18u));
            tmp[1] = (uint8_t)(0x80u | ((cp >> 12u) & 0x3Fu));
            tmp[2] = (uint8_t)(0x80u | ((cp >> 6u) & 0x3Fu));
            tmp[3] = (uint8_t)(0x80u | (cp & 0x3Fu));
            n = 4u;
        }

        if (dst != NULL && pos + n < dst_cap) {
            memcpy(dst + pos, tmp, n);
        }
        pos += n;
    }

    if (out_len != NULL) {
        *out_len = pos;
    }
    if (dst != NULL) {
        if (dst_cap == 0 || pos >= dst_cap) {
            if (dst_cap > 0) {
                dst[dst_cap - 1u] = '\0';
            }
            return NTFS_ERR_RANGE;
        }
        dst[pos] = '\0';
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_utf8_to_utf16le(const char *src, size_t src_bytes,
                                uint8_t *dst, size_t dst_cap_chars, size_t *out_chars) {
    if ((src == NULL && src_bytes > 0) || (dst == NULL && out_chars == NULL)) {
        return NTFS_ERR_INVAL;
    }

    const uint8_t *s = (const uint8_t *)src;
    size_t i = 0;
    size_t out_n = 0;

    while (i < src_bytes) {
        uint8_t b0 = s[i];
        uint32_t cp = 0;

        if (b0 < 0x80u) {
            cp = b0;
            i += 1u;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1u >= src_bytes) {
                return NTFS_ERR_ILSEQ;
            }
            uint8_t b1 = s[i + 1u];
            if ((b1 & 0xC0u) != 0x80u) {
                return NTFS_ERR_ILSEQ;
            }
            cp = ((uint32_t)(b0 & 0x1Fu) << 6u) | (uint32_t)(b1 & 0x3Fu);
            i += 2u;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2u >= src_bytes) {
                return NTFS_ERR_ILSEQ;
            }
            uint8_t b1 = s[i + 1u];
            uint8_t b2 = s[i + 2u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) {
                return NTFS_ERR_ILSEQ;
            }
            cp = ((uint32_t)(b0 & 0x0Fu) << 12u)
               | ((uint32_t)(b1 & 0x3Fu) << 6u)
               | (uint32_t)(b2 & 0x3Fu);
            if (cp < 0x800u) {
                return NTFS_ERR_ILSEQ;
            }
            /* Note: 0xD800..0xDFFF allowed for WTF-8 round-tripping */
            i += 3u;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3u >= src_bytes) {
                return NTFS_ERR_ILSEQ;
            }
            uint8_t b1 = s[i + 1u];
            uint8_t b2 = s[i + 2u];
            uint8_t b3 = s[i + 3u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
                return NTFS_ERR_ILSEQ;
            }
            cp = ((uint32_t)(b0 & 0x07u) << 18u)
               | ((uint32_t)(b1 & 0x3Fu) << 12u)
               | ((uint32_t)(b2 & 0x3Fu) << 6u)
               | (uint32_t)(b3 & 0x3Fu);
            if (cp < 0x10000u || cp > 0x10FFFFu) {
                return NTFS_ERR_ILSEQ;
            }
            i += 4u;
        } else {
            return NTFS_ERR_ILSEQ;
        }

        if (cp <= 0xFFFFu) {
            if (dst != NULL && out_n < dst_cap_chars) {
                ntfs_put_le16(dst + out_n * 2u, (uint16_t)cp);
            }
            out_n += 1u;
        } else {
            uint32_t v = cp - 0x10000u;
            uint16_t hi = (uint16_t)(0xD800u + (v >> 10u));
            uint16_t lo = (uint16_t)(0xDC00u + (v & 0x3FFu));
            if (dst != NULL && out_n + 1u < dst_cap_chars) {
                ntfs_put_le16(dst + out_n * 2u, hi);
                ntfs_put_le16(dst + (out_n + 1u) * 2u, lo);
            }
            out_n += 2u;
        }
    }

    if (out_chars != NULL) {
        *out_chars = out_n;
    }
    if (dst != NULL && out_n > dst_cap_chars) {
        return NTFS_ERR_RANGE;
    }
    return NTFS_OK;
}

int ntfs_upcase_cmp_utf16le(const ntfs_upcase_t *upcase,
                            const uint8_t *a, size_t a_chars,
                            const uint8_t *b, size_t b_chars) {
    size_t n = (a_chars < b_chars) ? a_chars : b_chars;
    for (size_t i = 0; i < n; ++i) {
        uint16_t ua = upcase_char(upcase, ntfs_le16(a + i * 2u));
        uint16_t ub = upcase_char(upcase, ntfs_le16(b + i * 2u));
        if (ua != ub) {
            return (ua < ub) ? -1 : 1;
        }
    }
    if (a_chars != b_chars) {
        return (a_chars < b_chars) ? -1 : 1;
    }
    return 0;
}

int ntfs_cmp_utf16le_exact(const uint8_t *a, size_t a_chars,
                           const uint8_t *b, size_t b_chars) {
    size_t n = (a_chars < b_chars) ? a_chars : b_chars;
    for (size_t i = 0; i < n; ++i) {
        uint16_t ca = ntfs_le16(a + i * 2u);
        uint16_t cb = ntfs_le16(b + i * 2u);
        if (ca != cb) {
            return (ca < cb) ? -1 : 1;
        }
    }
    if (a_chars != b_chars) {
        return (a_chars < b_chars) ? -1 : 1;
    }
    return 0;
}

int ntfs_collate_filename(const ntfs_upcase_t *upcase,
                          const uint8_t *a, size_t a_chars,
                          const uint8_t *b, size_t b_chars) {
    int cmp = ntfs_upcase_cmp_utf16le(upcase, a, a_chars, b, b_chars);
    if (cmp != 0) {
        return cmp;
    }
    return ntfs_cmp_utf16le_exact(a, a_chars, b, b_chars);
}

static bool is_win32_forbidden_char(uint16_t c) {
    if (c < 0x20u) {
        return true;
    }
    switch (c) {
    case '<':
    case '>':
    case ':':
    case '"':
    case '/':
    case '\\':
    case '|':
    case '?':
    case '*':
        return true;
    default:
        return false;
    }
}

static uint16_t ascii_toupper(uint16_t c) {
    if (c >= 'a' && c <= 'z') {
        return (uint16_t)(c - 0x20u);
    }
    return c;
}

static bool is_reserved_dos_name(const uint8_t *utf16le, size_t chars) {
    /* Extract prefix before first '.' */
    size_t stem_len = 0;
    while (stem_len < chars && ntfs_le16(utf16le + stem_len * 2u) != '.') {
        stem_len++;
    }
    if (stem_len < 3u || stem_len > 4u) {
        return false;
    }

    char stem[5];
    for (size_t i = 0; i < stem_len; ++i) {
        uint16_t c = ascii_toupper(ntfs_le16(utf16le + i * 2u));
        if (c > 0x7Fu) {
            return false;
        }
        stem[i] = (char)c;
    }
    stem[stem_len] = '\0';

    if (stem_len == 3u) {
        return strcmp(stem, "CON") == 0 || strcmp(stem, "PRN") == 0 ||
               strcmp(stem, "AUX") == 0 || strcmp(stem, "NUL") == 0;
    }
    if ((memcmp(stem, "COM", 3) == 0 || memcmp(stem, "LPT", 3) == 0) &&
        stem[3] >= '1' && stem[3] <= '9') {
        return true;
    }
    return false;
}

bool ntfs_name_is_valid_win32(const uint8_t *utf16le, size_t chars) {
    if (utf16le == NULL || chars == 0u || chars > NTFS_MAX_NAME_CHARS) {
        return false;
    }

    for (size_t i = 0; i < chars; ++i) {
        uint16_t c = ntfs_le16(utf16le + i * 2u);
        if (is_win32_forbidden_char(c)) {
            return false;
        }
    }

    uint16_t last = ntfs_le16(utf16le + (chars - 1u) * 2u);
    if (last == ' ' || last == '.') {
        return false;
    }

    if (is_reserved_dos_name(utf16le, chars)) {
        return false;
    }
    return true;
}

static bool is_invalid_dos_char(uint16_t c) {
    if (c <= 0x20u || c >= 0x7Fu || is_win32_forbidden_char(c)) {
        return true;
    }
    switch (c) {
    case '+':
    case ',':
    case ';':
    case '=':
    case '[':
    case ']':
        return true;
    default:
        return false;
    }
}

bool ntfs_name_is_8dot3(const uint8_t *utf16le, size_t chars) {
    if (!ntfs_name_is_valid_win32(utf16le, chars) || chars > 12u) {
        return false;
    }

    size_t dot_pos = chars;
    for (size_t i = 0; i < chars; ++i) {
        uint16_t c = ntfs_le16(utf16le + i * 2u);
        if (c == '.') {
            if (dot_pos != chars) {
                return false; /* Multiple dots */
            }
            dot_pos = i;
        } else if (is_invalid_dos_char(c)) {
            return false;
        }
    }

    size_t base_len = dot_pos;
    size_t ext_len = (dot_pos < chars) ? (chars - dot_pos - 1u) : 0u;

    if (base_len == 0u || base_len > 8u || ext_len > 3u) {
        return false;
    }
    if (dot_pos < chars && ext_len == 0u) {
        return false; /* Trailing dot */
    }

    /* Check uniform case within base and within ext (per ntfs-core.md §5.2) */
    bool base_has_upper = false;
    bool base_has_lower = false;
    for (size_t i = 0; i < base_len; ++i) {
        uint16_t c = ntfs_le16(utf16le + i * 2u);
        if (c >= 'A' && c <= 'Z') {
            base_has_upper = true;
        } else if (c >= 'a' && c <= 'z') {
            base_has_lower = true;
        }
    }
    if (base_has_upper && base_has_lower) {
        return false;
    }

    bool ext_has_upper = false;
    bool ext_has_lower = false;
    for (size_t i = 0; i < ext_len; ++i) {
        uint16_t c = ntfs_le16(utf16le + (dot_pos + 1u + i) * 2u);
        if (c >= 'A' && c <= 'Z') {
            ext_has_upper = true;
        } else if (c >= 'a' && c <= 'z') {
            ext_has_lower = true;
        }
    }
    if (ext_has_upper && ext_has_lower) {
        return false;
    }

    return true;
}

static uint16_t compute_8dot3_checksum(const uint8_t *utf16le, size_t chars, uint32_t salt) {
    uint16_t crc = (uint16_t)(salt * 0x9E37u);
    for (size_t i = 0; i < chars; ++i) {
        uint16_t c = ntfs_le16(utf16le + i * 2u);
        crc = (uint16_t)(((crc >> 1u) | ((crc & 1u) << 15u)) + c);
    }
    return crc;
}

ntfs_err_t ntfs_generate_8dot3(const ntfs_upcase_t *upcase,
                               const uint8_t *long_utf16le, size_t long_chars,
                               uint32_t attempt,
                               uint8_t *out_short_utf16le, size_t *out_short_chars) {
    if (long_utf16le == NULL || long_chars == 0u || attempt == 0u ||
        out_short_utf16le == NULL || out_short_chars == NULL) {
        return NTFS_ERR_INVAL;
    }

    /* Strip trailing spaces and dots */
    size_t trimmed_len = long_chars;
    while (trimmed_len > 0u) {
        uint16_t c = ntfs_le16(long_utf16le + (trimmed_len - 1u) * 2u);
        if (c == ' ' || c == '.') {
            trimmed_len--;
        } else {
            break;
        }
    }

    /* Find last dot for extension */
    size_t last_dot = trimmed_len;
    for (size_t i = trimmed_len; i > 0u; --i) {
        if (ntfs_le16(long_utf16le + (i - 1u) * 2u) == '.') {
            last_dot = i - 1u;
            break;
        }
    }

    /* Sanitize base (up to 6 chars needed) */
    uint16_t base[8];
    size_t base_len = 0;
    for (size_t i = 0; i < last_dot && base_len < 6u; ++i) {
        uint16_t c = ntfs_le16(long_utf16le + i * 2u);
        if (c == ' ' || c == '.') {
            continue;
        }
        c = upcase_char(upcase, c);
        if (is_invalid_dos_char(c)) {
            c = '_';
        }
        base[base_len++] = c;
    }
    if (base_len == 0u) {
        base[base_len++] = '_';
    }

    /* Sanitize extension (up to 3 chars) */
    uint16_t ext[3];
    size_t ext_len = 0;
    if (last_dot < trimmed_len) {
        for (size_t i = last_dot + 1u; i < trimmed_len && ext_len < 3u; ++i) {
            uint16_t c = ntfs_le16(long_utf16le + i * 2u);
            if (c == ' ' || c == '.') {
                continue;
            }
            c = upcase_char(upcase, c);
            if (is_invalid_dos_char(c)) {
                c = '_';
            }
            ext[ext_len++] = c;
        }
    }

    uint16_t out_u16[12];
    size_t out_n = 0;

    if (attempt <= 4u) {
        for (size_t i = 0; i < base_len; ++i) {
            out_u16[out_n++] = base[i];
        }
        out_u16[out_n++] = '~';
        out_u16[out_n++] = (uint16_t)('0' + attempt);
    } else {
        static const char hex[] = "0123456789ABCDEF";
        uint32_t idx = attempt - 5u;
        uint32_t salt = idx / 9u;
        uint32_t digit = (idx % 9u) + 1u;
        uint16_t hash = compute_8dot3_checksum(long_utf16le, long_chars, salt);

        size_t prefix_len = (base_len < 2u) ? base_len : 2u;
        for (size_t i = 0; i < prefix_len; ++i) {
            out_u16[out_n++] = base[i];
        }
        out_u16[out_n++] = (uint16_t)hex[(hash >> 12u) & 0x0Fu];
        out_u16[out_n++] = (uint16_t)hex[(hash >> 8u) & 0x0Fu];
        out_u16[out_n++] = (uint16_t)hex[(hash >> 4u) & 0x0Fu];
        out_u16[out_n++] = (uint16_t)hex[hash & 0x0Fu];
        out_u16[out_n++] = '~';
        out_u16[out_n++] = (uint16_t)('0' + digit);
    }

    if (ext_len > 0u) {
        out_u16[out_n++] = '.';
        for (size_t i = 0; i < ext_len; ++i) {
            out_u16[out_n++] = ext[i];
        }
    }

    for (size_t i = 0; i < out_n; ++i) {
        ntfs_put_le16(out_short_utf16le + i * 2u, out_u16[i]);
    }
    *out_short_chars = out_n;
    return NTFS_OK;
}
