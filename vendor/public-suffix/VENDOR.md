# Public Suffix List

- Upstream: https://publicsuffix.org/list/public_suffix_list.dat
- Snapshot: 2026-12-05
- SHA-256 of source list: `e9de58df2a953240db833fd0a7d7c173ac75e5b3c09a69e93cd85ca0b76eeb2c`
- Rules: 10545
- License: Mozilla Public License 2.0 (see LICENSE)

`list.js` is generated from the source list by removing comments and blank lines and embedding the
rules as a string. `tests/fixtures/public_suffix_list.dat` is the unmodified source snapshot used by
the checksum test.
