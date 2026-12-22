# Contributing

Thanks for helping improve Ghostbytes.

## Development

Ghostbytes requires a recent stable Rust toolchain.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

Run the real demo and HTML report while reviewing parser or report changes:

```sh
cargo run --quiet -- demo --scrub
```

## Adding Format Coverage

- Keep parsers safe and checked; the project forbids unsafe code.
- Add a small, deterministic fixture or synthetic test in the relevant module.
- Cover clean input, malformed/truncated input, and the expected finding code.
- Do not add third-party dependencies for a capability that the standard library can provide.
- Keep findings conservative and explain the limitation in the result and remediation text.

## Pull Requests

- Keep changes focused and describe the user-visible behavior.
- Include the relevant test command and results.
- Include an example for CLI or report changes when practical.
