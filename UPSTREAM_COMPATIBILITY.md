# MFTECmd upstream compatibility

Audit baseline: [MFTECmd 2026.10.1](https://github.com/EricZimmerman/MFTECmd/releases/tag/2026.10.1), compared with ResidentReaper `f956fbb`. This is a source-level review, not a new comparison of output files or a certification of parser equivalence. MFTECmd is the upstream behavioral reference, not a runtime dependency.

| Area | Findings / next steps |
| --- | --- |
| `$J` rewind | MFTECmd seeds directory names and parent references from allocated and deleted MFT records. ResidentReaper previously fell back to flattened current-state paths. This PR seeds directories by entry and allocation sequence, including the previous sequence for freed records, and adds regression cases for ancestor rename and deleted records. Raw mode remains unchanged. |
| Rewind residual gaps | Review handling of exact root references, cyclic parent chains, multiple filename attributes, caching, and event update order separately. No-MFT rewind remains an intentional ResidentReaper feature. |
| `$MFT` corruption diagnostics | Upstream `MFTRecordOut.ParseErrors` includes record-level parse issues; ResidentReaper's legacy 34-column schema does not contain this field. Implement real fixup and attribute diagnostics before exporting an equivalent field. |
| `$J` schema | Review unsigned upstream USN values vs. signed local values, `SourceFile` formatting, and JSON types/timestamps with fixtures; do not assume byte-identical exports. |
| Additional upstream features | `$LogFile`, `--lowmem`, simultaneous CSV/JSON and additional artifact types are separate scope decisions, not required for this rewind fix. |

## Validation plan

- Run the Rust unit tests and existing Linux/Windows CI.
- Compare both parsers on the same versioned, non-sensitive `$MFT`/`$J` fixtures. Include renamed and moved ancestors, deleted/reused directory records, malformed fixups/attributes, and sequence mismatches.
- Compare column names, row counts, normalized values, historical paths, and corruption diagnostics; record the upstream tag, fixture hashes and intentional differences.
- Update these notes after each upstream release review. Do not treat old accuracy figures as proof of current parity.

Upstream references: [UsnRewind.cs](https://github.com/EricZimmerman/MFTECmd/blob/2026.10.1/MFTECmd/UsnRewind.cs), [RewindTests.cs](https://github.com/EricZimmerman/MFTECmd/blob/2026.10.1/MFTECmd.Test/RewindTests.cs), [MFTRecordOut.cs](https://github.com/EricZimmerman/MFTECmd/blob/2026.10.1/MFTECmd/MFTRecordOut.cs).
