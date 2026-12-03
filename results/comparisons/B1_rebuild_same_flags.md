<!-- generated-by: drivergate -->
# DriverGate comparison report

> Experimental static-analysis proof of concept. Conclusions are qualified review guidance, not statements that a driver is safe or malicious. Nothing was executed.

## 1. Review disposition

- **Category:** <code>structurally_consistent</code>
- **Structural assessment (ignoring threat intel):** <code>structurally_consistent</code>
- **Qualifiers:** identical\_canonical\_functions
- **Recommended disposition:** No significant deviation from the reference was detected. This does not establish that the driver is free of vulnerabilities.
- **Composite score:** 0.000 (uncalibrated; not a probability)
- Rationale: all components below thresholds (composite 0.000)

## 2. Binary identity

| | Reference | Sample |
|---|---|---|
| SHA-256 | <code>b163884fb390f2a8b22b340598c81b07b38d30293f9a403ad64e5e1aea0b5740</code> | <code>e50fb6e25506651b4998c8f0670fc1f1065e928960735f8ccf2fd2582af66135</code> |
| Size (bytes) | 5120 | 5120 |
| Architecture | x86-64 | x86-64 |
| Canonical digest (prefix) | <code>a0169d2fca28ddac</code> | <code>bbd85724f091ba69</code> |
| Functions (canonical) | 4 | 4 |
| Imports | 8 | 8 |
| Signature blob present | false | false |
| Header checksum valid | true | true |
| Source | fixtures/bin/dg\_sample\_x64\_O2.sys | fixtures/bin/dg\_sample\_x64\_O2\_rebuild.sys |

Identical binary: false

## 3. Analysis toolchain

- DriverGate 0.1.0; matching: staged: role anchors -\> unique exact fingerprints -\> call-graph propagation -\> global greedy feature similarity
- Analysis config hash <code>18a36f1e999e0394</code>; scoring config hash <code>ff415a9fd38d2261</code>

## 4. Driver classification

- Reference: <code>kernel/wdm/control_device/software_only</code>
- Sample: <code>kernel/wdm/control_device/software_only</code>
- Compatible: **true**; template: <code>kernel/wdm/control-device</code> (implemented)

## 5. Reference identity and trust

- Reference supplied as a file, not from the reference store; no trust metadata recorded.
- Trust in a reference does not imply it is free of vulnerabilities.

## 6. Analysis coverage

- decoded coverage: reference 930‰, sample 930‰
- Annotations: reference none (unavailable): 0 accepted, 0 flagged, 0 rejected; sample none (unavailable): 0 accepted, 0 flagged, 0 rejected

## 7. Known-threat intelligence (separate from structural analysis)

- Checked: false; database: -; records: 0
- No threat-intelligence database supplied; known-threat status was not checked.

## 8. Findings

No findings.
## 9. Structural differences

Functions: reference 4, sample 4; matched 4 (identical normalised code 4, identical raw bytes 4, changed 0, uncertain 0); added 0; removed 0.

| Reference | Sample | Method | Certainty | Similarity | Differences |
|---|---|---|---|---|---|
| <code>F-099b2fa1c59a</code> @0x1000 | <code>F-099b2fa1c59a</code> @0x1000 | role_anchor | confirmed | 1.000 | identical |
| <code>F-3bc931605ff7</code> @0x1200 | <code>F-3bc931605ff7</code> @0x1200 | role_anchor | confirmed | 1.000 | identical |
| <code>F-94476bb269a6</code> @0x1050 | <code>F-94476bb269a6</code> @0x1050 | role_anchor | confirmed | 1.000 | identical |
| <code>F-c16a1b781c0e</code> @0x11d0 | <code>F-c16a1b781c0e</code> @0x11d0 | role_anchor | confirmed | 1.000 | identical |

## 10. Capability differences

No capability differences.

## 11. Interface differences

- Imports added: 
- Imports removed: 
- Exports added/removed:  / 
- IOCTL codes added/removed:  / 
- Privileged instruction categories added/removed:  / 

## 12. Component scores

| Component | Value | Formula | Inputs |
|---|---|---|---|
| structural | 0.000 | min(1, (removed + added + 0.5\*changed + 0.25\*uncertain + 0.1\*edge\_changes) / max(n\_ref, n\_sample)) | removed=0 added=0 changed=0 uncertain=0 edge\_changes=0 n\_ref=4 n\_sample=4 |
| capability | 0.000 | min(1, (sum w(added) + 0.5\*sum w(removed)) / 2) | added=\[\] removed=\[\] |
| interface | 0.000 | 0.4\*(1-J(imports)) + 0.2\*(1-J(dispatch majors)) + 0.1\*(1-J(exports)) + 0.3\*(1-J(IOCTL codes)); J(empty, empty) = 1 | J\_imports=1.0000 J\_dispatch=1.0000 J\_exports=1.0000 J\_ioctl=1.0000 |
| provenance | 0.000 | 0.5 \[ref signed blob, sample none\] + 0.25 \[sample checksum invalid, ref valid\] + 0.25 \[sample W+X section, ref none\] | ref\_signed=false sample\_signed=false ref\_checksum\_ok=true sample\_checksum\_ok=true ref\_wx=false sample\_wx=false |
| security | 0.000 | min(1, sum over added sensitive capabilities of w \* (1 if unexpected for template else 0.5) / 1) | added\_sensitive=\[\] |
| uncertainty | 0.028 | min(1, max(side\_ref, side\_sample) + 0.3\*uncertain\_matches/matched); side = 1 if unsupported, else 0.4\*(1-decoded) + 0.3\*min(1, unresolved\_indirect/functions) + 0.3\*truncated/functions | side\_ref=0.0280 side\_sample=0.0280 uncertain=0 matched=4 |

Composite = 0.35·structural + 0.20·capability + 0.15·interface + 0.10·provenance + 0.20·security = **0.000**.
Thresholds: anomalous composite 0.10, anomalous structural 0.20, security concern 0.25, insufficient uncertainty 0.60. Experimental, uncalibrated scores in \[0, 1\]. They rank review priority; they are not probabilities of maliciousness.

## 13. Uncertainty and limitations

- Uncertainty component: 0.028
- Function correspondences are heuristic; 'uncertain' matches may pair unrelated functions.
- Compiler inlining/outlining appears as added or removed functions even when behaviour is unchanged.
- Capabilities reflect imported routines and decoded instructions; dynamically resolved routines are invisible except via MmGetSystemRoutineAddress usage.
- Scores are uncalibrated heuristics derived from a handful of fixtures.
- An exact structural match does not prove the absence of vulnerabilities in either binary.
