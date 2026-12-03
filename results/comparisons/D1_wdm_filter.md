<!-- generated-by: drivergate -->
# DriverGate comparison report

> Experimental static-analysis proof of concept. Conclusions are qualified review guidance, not statements that a driver is safe or malicious. Nothing was executed.

## 1. Review disposition

- **Category:** <code>unknown</code>
- **Structural assessment (ignoring threat intel):** <code>unknown</code>
- **Recommended disposition:** No applicable trusted reference: obtain a reference for this driver class before relying on comparison.
- **Composite score:** 0.619 (uncalibrated; not a probability)
- Rationale: reference not applicable: classification differs (architectural\_role: reference=control\_device sample=filter; functional\_category: reference=software\_only sample=unknown)

## 2. Binary identity

| | Reference | Sample |
|---|---|---|
| SHA-256 | <code>b163884fb390f2a8b22b340598c81b07b38d30293f9a403ad64e5e1aea0b5740</code> | <code>72866aaa7f502243f6c4c57d6c2be57b403d35a070aafc4954f093e7fbb5c064</code> |
| Size (bytes) | 5120 | 4096 |
| Architecture | x86-64 | x86-64 |
| Canonical digest (prefix) | <code>a0169d2fca28ddac</code> | <code>638036a7f88f6268</code> |
| Functions (canonical) | 4 | 5 |
| Imports | 8 | 5 |
| Signature blob present | false | false |
| Header checksum valid | true | true |
| Source | fixtures/bin/dg\_sample\_x64\_O2.sys | fixtures/bin/dg\_filter\_x64\_O2.sys |

Identical binary: false

## 3. Analysis toolchain

- DriverGate 0.1.0; matching: staged: role anchors -\> unique exact fingerprints -\> call-graph propagation -\> global greedy feature similarity
- Analysis config hash <code>18a36f1e999e0394</code>; scoring config hash <code>ff415a9fd38d2261</code>

## 4. Driver classification

- Reference: <code>kernel/wdm/control_device/software_only</code>
- Sample: <code>kernel/wdm/filter/unknown</code>
- Compatible: **false**; template: <code>kernel/wdm/control-device</code> (implemented)
- Mismatch: architectural\_role: reference=control\_device sample=filter
- Mismatch: functional\_category: reference=software\_only sample=unknown

## 5. Reference identity and trust

- Reference supplied as a file, not from the reference store; no trust metadata recorded.
- Trust in a reference does not imply it is free of vulnerabilities.

## 6. Analysis coverage

- decoded coverage: reference 930‰, sample 886‰
- Annotations: reference none (unavailable): 0 accepted, 0 flagged, 0 rejected; sample none (unavailable): 0 accepted, 0 flagged, 0 rejected

## 7. Known-threat intelligence (separate from structural analysis)

- Checked: false; database: -; records: 0
- No threat-intelligence database supplied; known-threat status was not checked.

## 8. Findings

### FND-001 [medium] Reference is not applicable to this sample

- **Observed:** Reference kernel/wdm/control\_device/software\_only vs sample kernel/wdm/filter/unknown: architectural\_role: reference=control\_device sample=filter; functional\_category: reference=software\_only sample=unknown
- **Why it matters:** Structural differences against an unrelated reference are expected and not meaningful as anomaly evidence.
- **Evidence:** <code>hdr:subsystem</code>

### FND-002 [medium] Dispatch/IOCTL change: AddDevice candidate added

- **Observed:** F-87011ec6f71c
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-003 [medium] Dispatch/IOCTL change: IRP\_MJ\_PNP added

- **Observed:** handler F-04c6d3a9f313
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.
- **Evidence:** <code>ins:0x0000118e</code>

### FND-004 [medium] Function F-04c6d3a9f313 has no counterpart in the reference

- **Observed:** 31 instructions at RVA 0x10e0; roles \[dispatch:IRP\_MJ\_PNP, request\_forwarding, resource\_cleanup\]; imports \[ntoskrnl.exe\!IoDeleteDevice, ntoskrnl.exe\!IoDetachDevice, ntoskrnl.exe\!IofCallDriver\]; best candidate F-099b2fa1c59a (similarity 0.17)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000010e0</code>, <code>F-04c6d3a9f313</code>, <code>imp:ntoskrnl.exe!IoDeleteDevice</code>, <code>imp:ntoskrnl.exe!IoDetachDevice</code>, <code>imp:ntoskrnl.exe!IofCallDriver</code>

### FND-005 [medium] Function F-87011ec6f71c has no counterpart in the reference

- **Observed:** 5 instructions at RVA 0x10c0; roles \[add\_device\_candidate, registered\_callback\_candidate, request\_forwarding\]; imports \[ntoskrnl.exe\!IofCallDriver\]; best candidate F-c16a1b781c0e (similarity 0.15)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000010c0</code>, <code>F-87011ec6f71c</code>, <code>imp:ntoskrnl.exe!IofCallDriver</code>

### FND-006 [medium] Function F-c8da8a41eda8 has no counterpart in the reference

- **Observed:** 42 instructions at RVA 0x1010; roles \[add\_device\_candidate, device\_initialization, registered\_callback\_candidate, resource\_cleanup\]; imports \[ntoskrnl.exe\!IoAttachDeviceToDeviceStack, ntoskrnl.exe\!IoCreateDevice, ntoskrnl.exe\!IoDeleteDevice\]; best candidate F-3bc931605ff7 (similarity 0.21)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001010</code>, <code>F-c8da8a41eda8</code>, <code>imp:ntoskrnl.exe!IoAttachDeviceToDeviceStack</code>, <code>imp:ntoskrnl.exe!IoCreateDevice</code>, <code>imp:ntoskrnl.exe!IoDeleteDevice</code>

### FND-007 [low] New capability cap:device\_stack\_attach

- **Observed:** Attaches to or detaches from another driver's device stack (filtering) (medium)
- **Why it matters:** New reachable kernel functionality widens what the driver can do and what an attacker could abuse.
- **Evidence:** <code>imp:ntoskrnl.exe!IoAttachDeviceToDeviceStack</code>, <code>imp:ntoskrnl.exe!IoDetachDevice</code>

### FND-008 [low] Dispatch/IOCTL change: IOCTL 0x83372004 removed

- **Observed:** IOCTL code no longer handled
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-009 [low] Dispatch/IOCTL change: IOCTL 0x83372008 removed

- **Observed:** IOCTL code no longer handled
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-010 [low] Dispatch/IOCTL change: IOCTL 0x83376000 removed

- **Observed:** IOCTL code no longer handled
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-011 [low] Dispatch/IOCTL change: IRP\_MJ\_CLOSE removed

- **Observed:** reference handler F-c16a1b781c0e
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-012 [low] Dispatch/IOCTL change: IRP\_MJ\_CREATE removed

- **Observed:** reference handler F-c16a1b781c0e
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-013 [low] Dispatch/IOCTL change: IRP\_MJ\_DEVICE\_CONTROL removed

- **Observed:** reference handler F-94476bb269a6
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-014 [low] Import set changed

- **Observed:** added \[ntoskrnl.exe\!IoAttachDeviceToDeviceStack, ntoskrnl.exe\!IoDetachDevice, ntoskrnl.exe\!IofCallDriver\]; removed \[ntoskrnl.exe\!ExAllocatePoolWithTag, ntoskrnl.exe\!ExFreePoolWithTag, ntoskrnl.exe\!IoCreateSymbolicLink, ntoskrnl.exe\!IoDeleteSymbolicLink, ntoskrnl.exe\!IofCompleteRequest, ntoskrnl.exe\!RtlInitUnicodeString\]
- **Why it matters:** Imports define which kernel services the driver can call.
- **Evidence:** <code>imp:ntoskrnl.exe!IoAttachDeviceToDeviceStack</code>, <code>imp:ntoskrnl.exe!IoDetachDevice</code>, <code>imp:ntoskrnl.exe!IofCallDriver</code>

### FND-015 [low] Reference function F-94476bb269a6 has no counterpart in the sample

- **Observed:** 90 instructions; roles \[dispatch:IRP\_MJ\_DEVICE\_CONTROL, request\_completion\]; best candidate F-c8da8a41eda8 (similarity 0.06)
- **Why it matters:** Removed functions are often inlined by the compiler; check whether their responsibilities moved elsewhere.
- **Evidence:** <code>fn:0x00001050</code>, <code>F-94476bb269a6</code>

### FND-016 [low] Reference function F-c16a1b781c0e has no counterpart in the sample

- **Observed:** 9 instructions; roles \[dispatch:IRP\_MJ\_CLOSE, dispatch:IRP\_MJ\_CREATE, request\_completion\]; best candidate F-87011ec6f71c (similarity 0.15)
- **Why it matters:** Removed functions are often inlined by the compiler; check whether their responsibilities moved elsewhere.
- **Evidence:** <code>fn:0x000011d0</code>, <code>F-c16a1b781c0e</code>

### FND-017 [info] Capability cap:pool\_memory no longer present

- **Observed:** Allocates or frees kernel pool memory
- **Why it matters:** Removed functionality is usually benign but changes the expected behaviour profile.
- **Evidence:** <code>imp:ntoskrnl.exe!ExAllocatePoolWithTag</code>, <code>imp:ntoskrnl.exe!ExFreePoolWithTag</code>

### FND-018 [info] Capability cap:runtime\_support no longer present

- **Observed:** Kernel runtime library helpers (strings, memory, time, IRQL)
- **Why it matters:** Removed functionality is usually benign but changes the expected behaviour profile.
- **Evidence:** <code>imp:ntoskrnl.exe!RtlInitUnicodeString</code>

### FND-019 [info] 2 matched function(s) differ in normalised structure

- **Observed:** F-099b2fa1c59a -\> F-ef0edccda86b \[role\_anchor probable\]: import calls removed: ntoskrnl.exe\!ExFreePoolWithTag, ntoskrnl.exe\!IoDeleteDevice, ntoskrnl.exe\!IoDeleteSymbolicLink, ntoskrnl.exe\!RtlInitUnicodeString; constants removed: 0x70536744; string references removed: \\DosDevices\\DgSample; roles removed: resource\_cleanup; instructions 18 -\> 1; blocks 5 -\> 1; cfg edges 6 -\> 0 \| F-3bc931605ff7 -\> F-d...
- **Why it matters:** Changes inside corresponding functions may be compiler variation or modified logic; inspect the listed feature deltas.
- **Evidence:** <code>fn:0x00001000</code>, <code>fn:0x00001000</code>, <code>fn:0x00001200</code>, <code>fn:0x00001150</code>

## 9. Structural differences

Functions: reference 4, sample 5; matched 2 (identical normalised code 0, identical raw bytes 0, changed 2, uncertain 0); added 3; removed 2.

| Reference | Sample | Method | Certainty | Similarity | Differences |
|---|---|---|---|---|---|
| <code>F-099b2fa1c59a</code> @0x1000 | <code>F-ef0edccda86b</code> @0x1000 | role_anchor | probable | 0.104 | import calls removed: ntoskrnl.exe\!ExFreePoolWithTag, ntoskrnl.exe\!IoDeleteDevice, ntoskrnl.exe\!IoDeleteSymbolicLink, ntoskrnl.exe\!RtlInitUnicodeString; constants removed: 0x70536744; string references removed: \\DosDevices\\DgSample; roles removed: resource\_cleanup; instructions 18 -\> 1; blocks 5 -\> 1; cfg edges 6 -\> 0 |
| <code>F-3bc931605ff7</code> @0x1200 | <code>F-d900c64e8842</code> @0x1150 | role_anchor | confirmed | 0.091 | import calls removed: ntoskrnl.exe\!ExAllocatePoolWithTag, ntoskrnl.exe\!ExFreePoolWithTag, ntoskrnl.exe\!IoCreateDevice, ntoskrnl.exe\!IoCreateSymbolicLink, ntoskrnl.exe\!IoDeleteDevice, ntoskrnl.exe\!RtlInitUnicodeString; constants removed: 0x100, 0x10002, 0x70536744, 0x8337, 0xc000009a, 0xffffff7f; string references removed: \\Device\\DgSample, \\DosDevices\\DgSample; roles removed: device\_initialization... |

**Added functions (sample only):**

- <code>F-04c6d3a9f313</code> @0x10e0: 31 instructions, roles [dispatch:IRP\_MJ\_PNP, request\_forwarding, resource\_cleanup], imports [ntoskrnl.exe\!IoDeleteDevice, ntoskrnl.exe\!IoDetachDevice, ntoskrnl.exe\!IofCallDriver]
- <code>F-87011ec6f71c</code> @0x10c0: 5 instructions, roles [add\_device\_candidate, registered\_callback\_candidate, request\_forwarding], imports [ntoskrnl.exe\!IofCallDriver]
- <code>F-c8da8a41eda8</code> @0x1010: 42 instructions, roles [add\_device\_candidate, device\_initialization, registered\_callback\_candidate, resource\_cleanup], imports [ntoskrnl.exe\!IoAttachDeviceToDeviceStack, ntoskrnl.exe\!IoCreateDevice, ntoskrnl.exe\!IoDeleteDevice]

**Removed functions (reference only):**

- <code>F-94476bb269a6</code> @0x1050: 90 instructions, roles [dispatch:IRP\_MJ\_DEVICE\_CONTROL, request\_completion], imports [ntoskrnl.exe\!IofCompleteRequest]
- <code>F-c16a1b781c0e</code> @0x11d0: 9 instructions, roles [dispatch:IRP\_MJ\_CLOSE, dispatch:IRP\_MJ\_CREATE, request\_completion], imports [ntoskrnl.exe\!IofCompleteRequest]

**Call-graph changes:**

- removed <code>F-099b2fa1c59a</code> -> <code>import:ntoskrnl.exe!ExFreePoolWithTag</code> (probable; matched to sample F-ef0edccda86b)
- removed <code>F-099b2fa1c59a</code> -> <code>import:ntoskrnl.exe!IoDeleteDevice</code> (probable; matched to sample F-ef0edccda86b)
- removed <code>F-099b2fa1c59a</code> -> <code>import:ntoskrnl.exe!IoDeleteSymbolicLink</code> (probable; matched to sample F-ef0edccda86b)
- removed <code>F-099b2fa1c59a</code> -> <code>import:ntoskrnl.exe!RtlInitUnicodeString</code> (probable; matched to sample F-ef0edccda86b)
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!ExAllocatePoolWithTag</code> (confirmed; matched to sample F-d900c64e8842)
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!ExFreePoolWithTag</code> (confirmed; matched to sample F-d900c64e8842)
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!IoCreateDevice</code> (confirmed; matched to sample F-d900c64e8842)
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!IoCreateSymbolicLink</code> (confirmed; matched to sample F-d900c64e8842)
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!IoDeleteDevice</code> (confirmed; matched to sample F-d900c64e8842)
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!RtlInitUnicodeString</code> (confirmed; matched to sample F-d900c64e8842)

## 10. Capability differences

- added <code>cap:device_stack_attach</code> (medium)
- removed <code>cap:pool_memory</code> (low)
- removed <code>cap:runtime_support</code> (low)

## 11. Interface differences

- Imports added: ntoskrnl.exe\!IoAttachDeviceToDeviceStack, ntoskrnl.exe\!IoDetachDevice, ntoskrnl.exe\!IofCallDriver
- Imports removed: ntoskrnl.exe\!ExAllocatePoolWithTag, ntoskrnl.exe\!ExFreePoolWithTag, ntoskrnl.exe\!IoCreateSymbolicLink, ntoskrnl.exe\!IoDeleteSymbolicLink, ntoskrnl.exe\!IofCompleteRequest, ntoskrnl.exe\!RtlInitUnicodeString
- Exports added/removed:  / 
- Dispatch: IRP\_MJ\_PNP added (handler F-04c6d3a9f313)
- Dispatch: IRP\_MJ\_CLOSE removed (reference handler F-c16a1b781c0e)
- Dispatch: IRP\_MJ\_CREATE removed (reference handler F-c16a1b781c0e)
- Dispatch: IRP\_MJ\_DEVICE\_CONTROL removed (reference handler F-94476bb269a6)
- Dispatch: AddDevice candidate added (F-87011ec6f71c)
- Dispatch: IOCTL 0x83372004 removed (IOCTL code no longer handled)
- Dispatch: IOCTL 0x83372008 removed (IOCTL code no longer handled)
- Dispatch: IOCTL 0x83376000 removed (IOCTL code no longer handled)
- IOCTL codes added/removed:  / 0x83372004, 0x83372008, 0x83376000
- Privileged instruction categories added/removed:  / 

## 12. Component scores

| Component | Value | Formula | Inputs |
|---|---|---|---|
| structural | 1.000 | min(1, (removed + added + 0.5\*changed + 0.25\*uncertain + 0.1\*edge\_changes) / max(n\_ref, n\_sample)) | removed=2 added=3 changed=2 uncertain=0 edge\_changes=0 n\_ref=4 n\_sample=5 |
| capability | 0.425 | min(1, (sum w(added) + 0.5\*sum w(removed)) / 2) | added=\[0.6\] removed=\[0.25, 0.25\] |
| interface | 0.827 | 0.4\*(1-J(imports)) + 0.2\*(1-J(dispatch majors)) + 0.1\*(1-J(exports)) + 0.3\*(1-J(IOCTL codes)); J(empty, empty) = 1 | J\_imports=0.1818 J\_dispatch=0.0000 J\_exports=1.0000 J\_ioctl=0.0000 |
| provenance | 0.000 | 0.5 \[ref signed blob, sample none\] + 0.25 \[sample checksum invalid, ref valid\] + 0.25 \[sample W+X section, ref none\] | ref\_signed=false sample\_signed=false ref\_checksum\_ok=true sample\_checksum\_ok=true ref\_wx=false sample\_wx=false |
| security | 0.300 | min(1, sum over added sensitive capabilities of w \* (1 if unexpected for template else 0.5) / 1) | added\_sensitive=\[(0.6, false)\] |
| uncertainty | 0.046 | min(1, max(side\_ref, side\_sample) + 0.3\*uncertain\_matches/matched); side = 1 if unsupported, else 0.4\*(1-decoded) + 0.3\*min(1, unresolved\_indirect/functions) + 0.3\*truncated/functions | side\_ref=0.0280 side\_sample=0.0456 uncertain=0 matched=2 |

Composite = 0.35·structural + 0.20·capability + 0.15·interface + 0.10·provenance + 0.20·security = **0.619**.
Thresholds: anomalous composite 0.10, anomalous structural 0.20, security concern 0.25, insufficient uncertainty 0.60. Experimental, uncalibrated scores in \[0, 1\]. They rank review priority; they are not probabilities of maliciousness.

## 13. Uncertainty and limitations

- Uncertainty component: 0.046
- Function correspondences are heuristic; 'uncertain' matches may pair unrelated functions.
- Compiler inlining/outlining appears as added or removed functions even when behaviour is unchanged.
- Capabilities reflect imported routines and decoded instructions; dynamically resolved routines are invisible except via MmGetSystemRoutineAddress usage.
- Scores are uncalibrated heuristics derived from a handful of fixtures.
- An exact structural match does not prove the absence of vulnerabilities in either binary.
