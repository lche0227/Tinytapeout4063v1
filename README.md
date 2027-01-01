![](../../workflows/gds/badge.svg) ![](../../workflows/docs/badge.svg) ![](../../workflows/test/badge.svg) ![](../../workflows/fpga/badge.svg)

# AES-128 Encryption Core for Tiny Tapeout

A compact AES-128 encryption core in Verilog, designed for [Tiny Tapeout](https://tinytapeout.com). It reuses one round of hardware for all 10 AES rounds and loads data one byte at a time to fit Tiny Tapeout's pins.

| | |
|---|---|
| Function | AES-128 encryption of single 128-bit blocks |
| Latency | 10 clock cycles from `start` to `done` |
| Target clock | 50 MHz |
| Size | 4x2 tiles |
| Interface | 8-bit data in, 8-bit data out, 8 control inputs |
| Licence | Apache 2.0 |

## How it works

```
key, plaintext        +-----------------------------------------+
(1 byte at a time) -> | 128-bit key and plaintext registers     |
                      +-------------------+---------------------+
                                          | start
                      +-------------------v---------------------+
                      | One AES round, used 10 times            |
                      | SubBytes > ShiftRows > MixColumns > Key |
                      |       next round key made each cycle    |
                      +-------------------+---------------------+
                                          | done
ciphertext            +-------------------v---------------------+
(1 byte at a time) <- | 128-bit ciphertext register, byte mux   |
                      +-----------------------------------------+
```

- **One shared round.** Reusing the same logic saves area compared with building all 10 rounds.
- **Round keys on the fly.** Each key is worked out in the cycle that needs it, so none are stored in advance.
- **No setup cycle.** The first key addition happens on the `start` edge.
- **Final round.** MixColumns is skipped in round 10, as AES requires.

## Pins

| Pin | Direction | Use |
|---|---|---|
| `ui[7:0]` | Input | Key or plaintext byte |
| `uio[4:0]` | Input | Byte index: 0–15 for key, 16–31 for plaintext, 0–15 for reading ciphertext |
| `uio[5]` | Input | Write enable |
| `uio[6]` | Input | Start |
| `uio[7]` | Input | Output select |
| `uo[7:0]` | Output | Ciphertext byte when output select is 1 |
| `uo[0]` | Output | `done` when output select is 0 |

## Encrypt a block

Byte 0 is the most significant byte.

1. Hold `rst_n` low for at least 2 clock cycles, then release it.
2. Write the 16 key bytes to indexes 0–15 with write enable high, one per clock.
3. Write the 16 plaintext bytes to indexes 16–31 in the same way.
4. Set write enable low and pulse start for one clock.
5. Keep output select low and wait for `done` on `uo[0]`. It is high for one clock.
6. Set output select high and step the index from 0 to 15 to read the ciphertext.

To encrypt another block with the same key, repeat from step 3.

**Example (FIPS 197, Appendix B)**

```
Key:        2b7e151628aed2a6abf7158809cf4f3c
Plaintext:  3243f6a8885a308d313198a2e0370734
Ciphertext: 3925841d02dc09fbdc118597196a0b32
```

## Run the tests

You need Python 3, Make and [Icarus Verilog](https://steveicarus.github.io/iverilog/).

```sh
cd test
pip install -r requirements.txt
make
```

The [cocotb](https://www.cocotb.org/) test checks the core against known AES-128 results, including vectors from FIPS 197 and NIST SP 800-38A. The testbench also models the shared `uio` pins, so it catches a pin used as an input and an output at once.

## Files

| Path | Contents |
|---|---|
| `src/tt_um_lche0227_ZeeC05_aes_optimized_top.v` | Tiny Tapeout wrapper and byte interface |
| `src/aes_optimized_top.v` | Control logic, AES round and key schedule |
| `src/sub_byte.v`, `src/sbox.v` | SubBytes and the S-box table |
| `src/shift_row.v` | ShiftRows |
| `src/mix_col.v` | MixColumns |
| `test/` | Testbench and test vectors |
| `docs/info.md` | Tiny Tapeout datasheet |

## Limits

- Encryption only. There is no decryption.
- It handles one block at a time. Modes such as CBC, CTR and GCM need outside logic.
- It has no protection against side-channel attacks such as power analysis. Use it for learning, not for protecting real data.

## Contributing

Bug reports, questions and pull requests are welcome. Please run the tests before you open a pull request.

## Authors

[lche0227](https://github.com/lche0227) and [ZeeC05](https://github.com/ZeeC05). Built from the Tiny Tapeout Verilog template.

## Licence

[Apache 2.0](LICENSE)
