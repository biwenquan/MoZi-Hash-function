/*
The software is provided by the Institute of Commercial Cryptography Standards
(ICCS), and is used for algorithm submissions in the Next-generation Commercial
Cryptographic Algorithms Program (NGCC).

ICCS doesn't represent or warrant that the operation of the software will be
uninterrupted or error-free in all cases. ICCS will take no responsibility for
the use of the software or the results thereof, if the software is used for any
other purposes.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "CryptHash_AlgorithmInstance.h"

#define ULL unsigned long long

// Initial value of the last 64-bit word of the state, i.e. the upper half of the lane I[3,3]
// (Sect. 2.5, Table 5); all the other bits of IV are zero
#define IV_WORD 0x040318040003c000ULL

/// @brief The rotation offsets for ShiftRow
static const int rhoY[4][4] = {
    {0, 14, 20, 22},
    {0, 13, 68, 91},
    {0, 27, 42, 106},
    {0, 32, 48, 80}
};

/// @brief The round constants for AddRoundConstant
static const ULL RCON[24] = {
    0x24, 0x3f, 0x6a, 0x88, 0x85, 0xa3, 0x08, 0xd3, 0x13, 0x19, 0x8a, 0x2e,
    0x03, 0x70, 0x73, 0x44, 0xa4, 0x09, 0x38, 0x22, 0x29, 0x9f, 0x31, 0xd0
};

/// @brief The multiplication function for bit-sliced operations
static inline void MUL(ULL *x0, ULL *x1, ULL *x2, ULL *x3){
    ULL tmp = *x3; 
    *x3 = *x2; *x2 = *x1; *x1 = *x0; *x0 = tmp; // rotation
    *x1 ^= *x0; // XOR
}

/// @brief The bit-sliced MDS matrix multiplication
static inline void bitSliceMDS(ULL *x0, ULL *x1, ULL *x2, ULL *x3,
                        ULL *x4, ULL *x5, ULL *x6, ULL *x7,
                        ULL *x8, ULL *x9, ULL *xa, ULL *xb, 
                        ULL *xc, ULL *xd, ULL *xe, ULL *xf){
    *x8 ^= *xc; *x9 ^= *xd; *xa ^= *xe; *xb ^= *xf; // C ^= D
    *x0 ^= *x4; *x1 ^= *x5; *x2 ^= *x6; *x3 ^= *x7; // A ^= B
    MUL(x4, x5, x6, x7); // B = MUL(B)
    MUL(xc, xd, xe, xf); // D = MUL(D)
    *x4 ^= *x8; *x5 ^= *x9; *x6 ^= *xa; *x7 ^= *xb; // B ^= C
    *xc ^= *x0; *xd ^= *x1; *xe ^= *x2; *xf ^= *x3; // D ^= A
    MUL(x0, x1, x2, x3); // A = MUL(A)
    MUL(x0, x1, x2, x3); // A = MUL(A)
    MUL(x8, x9, xa, xb); // C = MUL(C)
    MUL(x8, x9, xa, xb); // C = MUL(C)
    *x8 ^= *xc; *x9 ^= *xd; *xa ^= *xe; *xb ^= *xf; // C ^= D
    *x0 ^= *x4; *x1 ^= *x5; *x2 ^= *x6; *x3 ^= *x7; // A ^= B
    *x4 ^= *x8; *x5 ^= *x9; *x6 ^= *xa; *x7 ^= *xb; // B ^= C
    *xc ^= *x0; *xd ^= *x1; *xe ^= *x2; *xf ^= *x3; // D ^= A
}

/// @brief The permutation function of MOZI-768
/// @param[in] state The base address of the internal state
/// @param[in] roundNum The number of rounds to execute (should be equal to 24)
void permutation(unsigned char *state, int roundNum){
    ULL A[4][4][2], B[4][4][2], C[4][4][2], D[4][4][2];
    // load state into S
    for (int i = 0; i < 4; i ++){
        for (int j = 0; j < 4; j ++){
            A[i][j][0] = 0;
            A[i][j][1] = 0;
            for (int k = 7; k >= 0; k --){
                A[i][j][0] <<= 8;
                A[i][j][0] |= state[(i * 4 + j) * 16 + k];
                
                A[i][j][1] <<= 8;
                A[i][j][1] |= state[(i * 4 + j) * 16 + k + 8];
            }
        }
    }

    for (int r = 0; r < roundNum; r++) {
        // s-box
        for (int y = 0; y < 4; y ++){
            for (int k = 0; k < 2; k ++){
                B[3][y][k] = (A[3][y][k] & A[2][y][k]) ^ A[1][y][k];
                B[1][y][k] = (A[2][y][k] | A[1][y][k]) ^ A[0][y][k];
                B[0][y][k] = (B[3][y][k] & A[0][y][k]) ^ A[3][y][k];
                B[2][y][k] = (B[1][y][k] & A[3][y][k]) ^ A[2][y][k];
            }
        }

        // MC (bit-sliced MDS)
        memcpy(C, B, sizeof(B));
        bitSliceMDS(&C[0][0][0], &C[1][0][0], &C[2][0][0], &C[3][0][0],
                    &C[0][1][0], &C[1][1][0], &C[2][1][0], &C[3][1][0],
                    &C[0][2][0], &C[1][2][0], &C[2][2][0], &C[3][2][0],
                    &C[0][3][0], &C[1][3][0], &C[2][3][0], &C[3][3][0]);
        bitSliceMDS(&C[0][0][1], &C[1][0][1], &C[2][0][1], &C[3][0][1],
                    &C[0][1][1], &C[1][1][1], &C[2][1][1], &C[3][1][1],
                    &C[0][2][1], &C[1][2][1], &C[2][2][1], &C[3][2][1],
                    &C[0][3][1], &C[1][3][1], &C[2][3][1], &C[3][3][1]);

        // ShiftRow
        for (int x = 0; x < 4; x ++){
            for (int y = 0; y < 4; y ++){
                if (rhoY[r%4][y] == 0) {
                    D[x][y][0] = C[x][y][0];
                    D[x][y][1] = C[x][y][1];
                }
                else if (rhoY[r%4][y] < 64){
                    D[x][y][0] = (C[x][y][0] >> rhoY[r%4][y]) | (C[x][y][1] << (64 - rhoY[r%4][y]));
                    D[x][y][1] = (C[x][y][1] >> rhoY[r%4][y]) | (C[x][y][0] << (64 - rhoY[r%4][y]));
                }
                else if (rhoY[r%4][y] > 64){
                    D[x][y][0] = (C[x][y][1] >> (rhoY[r%4][y] - 64)) | (C[x][y][0] << (128 - rhoY[r%4][y]));
                    D[x][y][1] = (C[x][y][0] >> (rhoY[r%4][y] - 64)) | (C[x][y][1] << (128 - rhoY[r%4][y]));
                }
                else {
                    D[x][y][0] = C[x][y][1];
                    D[x][y][1] = C[x][y][0];
                }
            }
        }

        // add constants
        D[3][3][0] ^= RCON[r];
        memcpy(A, D, sizeof(D));
    }

    // store state back to output
    for (int i = 0; i < 4; i ++){
        for (int j = 0; j < 4; j ++){
            for (int k = 0; k < 8; k ++){
                state[(i * 4 + j) * 16 + k] = (A[i][j][0] >> (8 * k)) & 0xFF;
                state[(i * 4 + j) * 16 + k + 8] = (A[i][j][1] >> (8 * k)) & 0xFF;
            }
        }
    }
}

/// @brief The hash function based on F-sponge construction
/// @param[in] hash The hash length in BYTES (should be equal to 128)
/// @param[in] rate The rate in BYTES (should be equal to 120)
/// @param[in] input The base address of message
/// @param[in] input_len_bits The length of message in BITS
/// @param[in] output_len_bits The length of digest in BITS (should be equal to hash)
/// @param[out] output The base address of digest
/// @return 0 for success, -1 for error
int hash_Fsponge(int hash, int rate, const unsigned char *input, ULL input_len_bits, int output_len_bits, unsigned char *output){
    if (rate != 120 || hash != 128 || output_len_bits != hash * 8 || input_len_bits > (UINT64_MAX - 8*rate)){
        //printf("Invalid rate or hash length\n");
        return -1;
    }
    unsigned char state[256];
    // initialization: I <- IV (domain separation); the word is stored in the bytes
    // 248..255 of the state, least significant byte first
    memset(state, 0, sizeof(state));
    for (int i = 0; i < 8; i++) {
        state[248 + i] = (unsigned char)(IV_WORD >> (8 * i));
    }
    // padding
    ULL padded_input_len_bits = ((input_len_bits + rate*8) / (rate*8)) * rate*8;
    ULL padded_input_len = padded_input_len_bits / 8;
    unsigned char *padded_input = (unsigned char *)malloc(padded_input_len);
    if (padded_input == NULL) {
        return -1;
    }
    memset(padded_input, 0, padded_input_len);
    ULL full_bytes = input_len_bits / 8;
    int remaining_bits = input_len_bits % 8;
    if (full_bytes > 0) {
        memcpy(padded_input, input, full_bytes);
    }
    // padding M || 1 || 0^*: bits are numbered from the least significant bit of each byte
    if (remaining_bits > 0) {
        // the interface stores the last remaining_bits bits of the message in the high-order
        // bits of the last byte: move them to the low-order bits, then append the bit 1
        padded_input[full_bytes] = (unsigned char)((input[full_bytes] >> (8 - remaining_bits)) | (1u << remaining_bits));
    } else {
        padded_input[full_bytes] = 0x01; // for whole bytes, the padding appends the byte 0x01
    }
    // absorbing phase
    ULL blocks = padded_input_len / rate;
    unsigned char forward[256];
    memset(forward, 0, sizeof(forward));
    for (ULL i = 0; i < blocks; i++) {
        for (int j = 0; j < rate; j++) {
            state[j] ^= padded_input[i * rate + j];
        }
        if (i == blocks - 1) {
            state[248] ^= 0x01; // last block: xor the constant 1 into the last 64-bit word
        }
        memcpy(forward + rate, state + rate, 256 - rate);
        permutation(state, 24);
        // feedforward
        for (int j = rate; j < 256; j++) {
            state[j] ^= forward[j];
        }
    }
    // squeezing phase
    for (int i = 0; i < hash; i ++){
        output[i] = state[256 - hash + i];
    }
    free(padded_input);
    return 0;
}

int CryptHash(int digest_len_bits, const unsigned char *msg, unsigned long long msg_len_bits, unsigned char *digest)
{
    if(digest_len_bits != DIGEST_BIT_LENGTH) {
        return -1;
    }
    return hash_Fsponge(digest_len_bits / 8, 120, msg, msg_len_bits, digest_len_bits, digest);
}
