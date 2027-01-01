/* Copyright (C) 2025 TG11  -  AGPL-3.0-or-later (see LICENSE)
 *
 * vulp_rs - the arithmetic of VFA2's recovery data (VFA2.md, "Recovery data"): a matrix over GF(2^8) times blocks of
 * bytes. Reed-Solomon encoding and decoding are both this one product; vfa2_recovery.py chooses the matrix.
 *
 * The field is GF(2)[x] / (x^8 + x^4 + x^3 + x^2 + 1), 0x11d. For one input block, a table gives for each byte value its
 * products with that block's coefficients, eight rows to a 64-bit word, so one look-up serves eight output blocks.
 */
#include "vulp.h"
#include <stdlib.h>
#include <string.h>

#define SLICE 4096u                          /* positions done at a time, so that tables and sums stay in the cache */

static uint8_t mul2(uint8_t a) { return (uint8_t)((a << 1) ^ ((a >> 7) * 0x1d)); }

int vulp_rs_apply(const uint8_t *matrix, size_t rows, size_t cols, const uint8_t *data, size_t size, uint8_t *out)
{
    size_t w = (rows + 7) / 8, at, c, r, i, j;
    uint64_t *tab, *acc;
    if (rows < 1 || rows > 255 || cols < 1 || cols > 255) return VULP_E_PARAM;
    tab = (uint64_t *)malloc(256 * w * sizeof *tab);
    acc = (uint64_t *)malloc((size_t)SLICE * w * sizeof *acc);
    if (!tab || !acc) { free(tab); free(acc); return VULP_E_NOMEM; }
    for (at = 0; at < size; at += SLICE) {
        size_t n = size - at < SLICE ? size - at : SLICE;
        memset(acc, 0, n * w * sizeof *acc);
        for (c = 0; c < cols; c++) {
            const uint8_t *in = data + c * size + at;
            uint8_t row[256];
            memset(row, 0, sizeof row);
            for (r = 0; r < rows; r++) row[r] = matrix[r * cols + c];
            memset(tab, 0, w * sizeof *tab);
            for (i = 1; i < 256; i <<= 1) {
                memcpy(tab + i * w, row, w * sizeof *tab);              /* only xor follows: the byte order does not matter */
                for (j = 1; j < i; j++)
                    for (r = 0; r < w; r++) tab[(i + j) * w + r] = tab[i * w + r] ^ tab[j * w + r];
                for (r = 0; r < rows; r++) row[r] = mul2(row[r]);
            }
            if (w == 1) for (i = 0; i < n; i++) acc[i] ^= tab[in[i]];
            else if (w == 2) for (i = 0; i < n; i++) {
                const uint64_t *t = tab + (size_t)in[i] * 2;
                acc[2 * i] ^= t[0]; acc[2 * i + 1] ^= t[1];
            }
            else for (i = 0; i < n; i++) {
                const uint64_t *t = tab + (size_t)in[i] * w;
                uint64_t *a = acc + i * w;
                for (r = 0; r < w; r++) a[r] ^= t[r];
            }
        }
        for (r = 0; r < rows; r++) {
            const uint8_t *a = (const uint8_t *)acc + r;
            uint8_t *o = out + r * size + at;
            for (i = 0; i < n; i++) o[i] = a[i * w * sizeof *acc];
        }
    }
    free(tab); free(acc);
    return VULP_OK;
}
