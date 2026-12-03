<!-- generated-by: drivergate -->
# DriverGate comparison report

> Experimental static-analysis proof of concept. Conclusions are qualified review guidance, not statements that a driver is safe or malicious. Nothing was executed.

## 1. Review disposition

- **Category:** <code>known_vulnerable</code>
- **Structural assessment (ignoring threat intel):** <code>potential_security_concern</code>
- **Recommended disposition:** Block unless an approved exception exists; the driver is catalogued as vulnerable.
- **Composite score:** 0.385 (uncalibrated; not a probability)
- Rationale: SHA-256 matches a known-vulnerable record (database lookup, not independent detection)
- Rationale: security component 0.600 \>= 0.25: security-sensitive capabilities were added

## 2. Binary identity

| | Reference | Sample |
|---|---|---|
| SHA-256 | <code>b163884fb390f2a8b22b340598c81b07b38d30293f9a403ad64e5e1aea0b5740</code> | <code>40894d64cf53690160b4044ffde625c88103562ce9e2f1867efe1ef6e9786105</code> |
| Size (bytes) | 5120 | 6144 |
| Architecture | x86-64 | x86-64 |
| Canonical digest (prefix) | <code>a0169d2fca28ddac</code> | <code>eb72edb32fb1b069</code> |
| Functions (canonical) | 4 | 5 |
| Imports | 8 | 10 |
| Signature blob present | false | false |
| Header checksum valid | true | true |
| Source | fixtures/bin/dg\_sample\_x64\_O2.sys | fixtures/bin/dg\_sample\_procnotify\_x64\_O2.sys |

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

- decoded coverage: reference 930‰, sample 945‰
- Annotations: reference none (unavailable): 0 accepted, 0 flagged, 0 rejected; sample none (unavailable): 0 accepted, 0 flagged, 0 rejected

## 7. Known-threat intelligence (separate from structural analysis)

- Checked: true; database: benchmark-synthetic-intel; records: 3
- Match: <code>known_vulnerable</code> — SYNTHETIC: benign fixture registered as known-vulnerable to exercise the matching path (source: DriverGate benchmark, synthetic: true)
- Hash matched a SYNTHETIC test record. This demonstrates the matching path only.

## 8. Findings

### FND-001 [high] SHA-256 matches a known\_vulnerable record

- **Observed:** Record 'SYNTHETIC: benign fixture registered as known-vulnerable to exercise the matching path' from DriverGate benchmark (SYNTHETIC test record)
- **Why it matters:** Catalogued drivers should be handled per policy. This is a lookup, not an independent detection.
- **Evidence:** <code>sha256:40894d64cf53690160b4044ffde625c88103562ce9e2f1867efe1ef6e9786105</code>

### FND-002 [medium] New capability cap:process\_monitor\_callbacks

- **Observed:** Registers system-wide process, thread, image-load, object or registry callbacks (medium); not expected for this driver category
- **Why it matters:** New reachable kernel functionality widens what the driver can do and what an attacker could abuse.
- **Evidence:** <code>imp:ntoskrnl.exe!PsSetCreateProcessNotifyRoutine</code>

### FND-003 [medium] Dispatch/IOCTL change: IOCTL 0x8337200c added

- **Observed:** device 0x8337, function 0x803, METHOD\_BUFFERED, FILE\_ANY\_ACCESS
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.
- **Evidence:** <code>ins:0x000010df</code>

### FND-004 [medium] Dispatch/IOCTL change: IOCTL 0x83376010 added

- **Observed:** device 0x8337, function 0x804, METHOD\_BUFFERED, FILE\_READ\_ACCESS
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.
- **Evidence:** <code>ins:0x000010f9</code>

### FND-005 [low] Import set changed

- **Observed:** added \[ntoskrnl.exe\!PsSetCreateProcessNotifyRoutine, ntoskrnl.exe\!memcpy\]; removed \[\]
- **Why it matters:** Imports define which kernel services the driver can call.
- **Evidence:** <code>imp:ntoskrnl.exe!PsSetCreateProcessNotifyRoutine</code>, <code>imp:ntoskrnl.exe!memcpy</code>

### FND-006 [low] Function F-9b0bbb7ff470 has no counterpart in the reference

- **Observed:** 7 instructions at RVA 0x10a0; roles \[registered\_callback\_candidate\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000010a0</code>, <code>F-9b0bbb7ff470</code>

### FND-007 [info] 3 matched function(s) differ in normalised structure

- **Observed:** F-099b2fa1c59a -\> F-cf436b54c5c9 \[role\_anchor probable\]: import calls added: ntoskrnl.exe\!PsSetCreateProcessNotifyRoutine; roles added: callback\_registration; instructions 18 -\> 21 \| F-3bc931605ff7 -\> F-3b42c75608b8 \[role\_anchor confirmed\]: import calls added: ntoskrnl.exe\!IoDeleteSymbolicLink, ntoskrnl.exe\!PsSetCreateProcessNotifyRoutine; roles added: callback\_registration; instructions 68 -\> 80;...
- **Why it matters:** Changes inside corresponding functions may be compiler variation or modified logic; inspect the listed feature deltas.
- **Evidence:** <code>fn:0x00001000</code>, <code>fn:0x00001000</code>, <code>fn:0x00001200</code>, <code>fn:0x00001400</code>, <code>fn:0x00001050</code>, <code>fn:0x000010c0</code>

## 9. Structural differences

Functions: reference 4, sample 5; matched 4 (identical normalised code 1, identical raw bytes 0, changed 3, uncertain 0); added 1; removed 0.

| Reference | Sample | Method | Certainty | Similarity | Differences |
|---|---|---|---|---|---|
| <code>F-099b2fa1c59a</code> @0x1000 | <code>F-cf436b54c5c9</code> @0x1000 | role_anchor | probable | 0.828 | import calls added: ntoskrnl.exe\!PsSetCreateProcessNotifyRoutine; roles added: callback\_registration; instructions 18 -\> 21 |
| <code>F-3bc931605ff7</code> @0x1200 | <code>F-3b42c75608b8</code> @0x1400 | role_anchor | confirmed | 0.835 | import calls added: ntoskrnl.exe\!IoDeleteSymbolicLink, ntoskrnl.exe\!PsSetCreateProcessNotifyRoutine; roles added: callback\_registration; instructions 68 -\> 80; blocks 9 -\> 12; cfg edges 10 -\> 14 |
| <code>F-94476bb269a6</code> @0x1050 | <code>F-58c6fee0a60e</code> @0x10c0 | role_anchor | probable | 0.504 | import calls added: ntoskrnl.exe\!ExAllocatePoolWithTag, ntoskrnl.exe\!ExFreePoolWithTag, ntoskrnl.exe\!memcpy; constants added: 0x6b436744, 0x80078071, 0x8337200c, 0x83376010, 0xc000009a, 0xfff1, 0xffff; roles added: resource\_allocation, resource\_cleanup; instructions 90 -\> 188; blocks 21 -\> 37; cfg edges 30 -\> 56 |
| <code>F-c16a1b781c0e</code> @0x11d0 | <code>F-c16a1b781c0e</code> @0x1070 | role_anchor | confirmed | 1.000 | identical |

**Added functions (sample only):**

- <code>F-9b0bbb7ff470</code> @0x10a0: 7 instructions, roles [registered\_callback\_candidate], imports []

**Call-graph changes:**

- added <code>F-cf436b54c5c9</code> -> <code>import:ntoskrnl.exe!PsSetCreateProcessNotifyRoutine</code> (probable; matched to reference F-099b2fa1c59a)
- added <code>F-3b42c75608b8</code> -> <code>import:ntoskrnl.exe!IoDeleteSymbolicLink</code> (confirmed; matched to reference F-3bc931605ff7)
- added <code>F-3b42c75608b8</code> -> <code>import:ntoskrnl.exe!PsSetCreateProcessNotifyRoutine</code> (confirmed; matched to reference F-3bc931605ff7)
- added <code>F-58c6fee0a60e</code> -> <code>import:ntoskrnl.exe!ExAllocatePoolWithTag</code> (probable; matched to reference F-94476bb269a6)
- added <code>F-58c6fee0a60e</code> -> <code>import:ntoskrnl.exe!ExFreePoolWithTag</code> (probable; matched to reference F-94476bb269a6)
- added <code>F-58c6fee0a60e</code> -> <code>import:ntoskrnl.exe!memcpy</code> (probable; matched to reference F-94476bb269a6)

## 10. Capability differences

- added <code>cap:process_monitor_callbacks</code> (medium, unexpected for template)

## 11. Interface differences

- Imports added: ntoskrnl.exe\!PsSetCreateProcessNotifyRoutine, ntoskrnl.exe\!memcpy
- Imports removed: 
- Exports added/removed:  / 
- Dispatch: IOCTL 0x8337200c added (device 0x8337, function 0x803, METHOD\_BUFFERED, FILE\_ANY\_ACCESS)
- Dispatch: IOCTL 0x83376010 added (device 0x8337, function 0x804, METHOD\_BUFFERED, FILE\_READ\_ACCESS)
- IOCTL codes added/removed: 0x8337200c, 0x83376010 / 
- Privileged instruction categories added/removed:  / 

## 12. Component scores

| Component | Value | Formula | Inputs |
|---|---|---|---|
| structural | 0.500 | min(1, (removed + added + 0.5\*changed + 0.25\*uncertain + 0.1\*edge\_changes) / max(n\_ref, n\_sample)) | removed=0 added=1 changed=3 uncertain=0 edge\_changes=0 n\_ref=4 n\_sample=5 |
| capability | 0.300 | min(1, (sum w(added) + 0.5\*sum w(removed)) / 2) | added=\[0.6\] removed=\[\] |
| interface | 0.200 | 0.4\*(1-J(imports)) + 0.2\*(1-J(dispatch majors)) + 0.1\*(1-J(exports)) + 0.3\*(1-J(IOCTL codes)); J(empty, empty) = 1 | J\_imports=0.8000 J\_dispatch=1.0000 J\_exports=1.0000 J\_ioctl=0.6000 |
| provenance | 0.000 | 0.5 \[ref signed blob, sample none\] + 0.25 \[sample checksum invalid, ref valid\] + 0.25 \[sample W+X section, ref none\] | ref\_signed=false sample\_signed=false ref\_checksum\_ok=true sample\_checksum\_ok=true ref\_wx=false sample\_wx=false |
| security | 0.600 | min(1, sum over added sensitive capabilities of w \* (1 if unexpected for template else 0.5) / 1) | added\_sensitive=\[(0.6, true)\] |
| uncertainty | 0.028 | min(1, max(side\_ref, side\_sample) + 0.3\*uncertain\_matches/matched); side = 1 if unsupported, else 0.4\*(1-decoded) + 0.3\*min(1, unresolved\_indirect/functions) + 0.3\*truncated/functions | side\_ref=0.0280 side\_sample=0.0220 uncertain=0 matched=4 |

Composite = 0.35·structural + 0.20·capability + 0.15·interface + 0.10·provenance + 0.20·security = **0.385**.
Thresholds: anomalous composite 0.10, anomalous structural 0.20, security concern 0.25, insufficient uncertainty 0.60. Experimental, uncalibrated scores in \[0, 1\]. They rank review priority; they are not probabilities of maliciousness.

## 13. Uncertainty and limitations

- Uncertainty component: 0.028
- Function correspondences are heuristic; 'uncertain' matches may pair unrelated functions.
- Compiler inlining/outlining appears as added or removed functions even when behaviour is unchanged.
- Capabilities reflect imported routines and decoded instructions; dynamically resolved routines are invisible except via MmGetSystemRoutineAddress usage.
- Scores are uncalibrated heuristics derived from a handful of fixtures.
- An exact structural match does not prove the absence of vulnerabilities in either binary.
