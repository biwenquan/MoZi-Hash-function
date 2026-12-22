# MoZi-Hash-function
a hash function family submitted to the Next-GenerationCommercial Cryptography (NGCC) program

## Revision of December 2026

The specification, the reference and optimized implementations and all known-answer
test vectors have been updated. The digests of all versions change with this revision.

Specification (Section 2):

- Bit and byte ordering are now stated explicitly: bits are numbered from the least
  significant bit of each byte, and the lane `I[x,y]` is the little-endian integer formed
  by the bytes `16(4x+y)` to `16(4x+y)+15` of the state. For a message made of whole bytes,
  the padding `M || 1 || 0^*` appends the byte `0x01`.
- Domain separation (Section 2.5): the initial state `IV` is zero except its last 64-bit
  word (the upper half of the lane `I[3,3]`), a 64-bit constant encoding the version, the
  mode, the number of rounds, the digest size and the rate. It replaces the 4-bit domain
  encoding of the previous revision.
- In `F-SPONGE`, the last block is marked by the constant `1`, XORed into the least
  significant bit of the last word. It no longer overlaps with the domain encoding.
- The number of squeezing iterations of `SPONGE` is `ceil(l/r) - 1`.
- Equation (4) of ShiftRow is corrected to `D[x,y,z] = C[x,y,(z + rho) mod 128]`, in
  accordance with `RotR` and with the implementations.

Implementations:

- Both implementations follow the revised specification. Through the NGCC interface, the
  last bits of a message whose length is not a multiple of 8 are stored in the high-order
  bits of its last byte; they are moved to the low-order bits before padding. The last bits
  of an XOF output whose length is not a multiple of 8 are returned in the same way.
- Reference implementation: the output length is also checked inside the fixed-length
  functions, and the XOF squeezing no longer overflows for very large output lengths.
- Optimized implementation: MOZI-512-XOF used the domain encoding of MOZI-512 and therefore
  disagreed with the reference implementation and the test vectors; it now uses its own
  initial value. The fixed-length versions check the output length inside the hash function
  and error paths no longer print to `stdout`.

Test vectors: all files in `Test Vector/` have been regenerated with the reference
implementation; the optimized implementation produces identical files.
