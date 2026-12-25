# rv64-emu — a 32-bit guest that hosts 64-bit code

The Lean kernel is a 64-bit program; the Ziren zkVM is 32-bit (MIPS32r2). A
Ziren guest cannot host the checker directly — but it can **emulate** a 64-bit
machine. This crate is that emulator: a deterministic, `no_std` RV64IM
interpreter, small enough to run inside the zkVM guest.

## What it is

- RV64IM: base integer ISA + M extension (mul/div), the instructions a
  statically-linked guest needs.
- No floating point, no compressed (RVC) instructions, no general CSRs.
- Fails closed: an unimplemented encoding or an out-of-bounds access is a
  `Trap`, not a silent misstep.
- `ecall` with `a7 = 93` halts with `a0` as the exit code.

## What is proven, and by what

The Ziren guest (`attest/rust/attest-rv64-guest`) reads an RV64IM ELF, runs it in
this emulator for a bounded instruction budget, and commits
`(ok, exit_code)`. The zkVM proof therefore attests *"this ELF, run for at most
`fuel` instructions, exited with `code`"* — the emulator is part of the guest,
so it is inside the proof, not trusted outside it.

## Tests

```sh
cargo test --release        # 5 unit tests + a real rv64 ELF (built by rustc)
```

The ELF test builds a program for `riscv64gc-unknown-none-elf`
(`RUSTFLAGS="-C target-feature=-c"`, `.option norvc`) that exits with 42, loads
it, and asserts the emulator reports `Exit(42)`.

## Measured

Running that 1400-byte ELF in the Ziren guest: **66,101 instructions**, exit 42.
A non-ELF input is rejected (ok=0).
