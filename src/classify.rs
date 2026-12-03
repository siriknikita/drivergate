//! Hierarchical driver classification and category templates.
//!
//! Classification is a deterministic, evidence-backed inference with explicit
//! confidence; "unknown" is always an allowed answer. Templates describe the
//! roles and capabilities expected of a driver category, not a source layout.

use crate::canonical::CanonicalRepr;
use crate::evidence::BinaryEvidence;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Inferred {
    pub value: String,
    /// high | medium | low | none
    pub confidence: String,
    pub basis: Vec<String>,
}

fn inferred(value: &str, confidence: &str, basis: Vec<String>) -> Inferred {
    Inferred {
        value: value.into(),
        confidence: confidence.into(),
        basis,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Classification {
    pub execution_mode: Inferred,
    pub framework: Inferred,
    pub architectural_role: Inferred,
    pub functional_category: Inferred,
    pub manufacturer: Inferred,
    pub product_family: Inferred,
    pub version: Inferred,
    /// execution_mode/framework/role/category
    pub path: String,
    pub template: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Template {
    pub id: &'static str,
    pub title: &'static str,
    /// implemented | stub
    pub maturity: &'static str,
    pub description: &'static str,
    pub execution_mode: &'static str,
    pub framework: &'static str,
    pub architectural_role: &'static str,
    pub required_roles: &'static [&'static str],
    pub expected_roles: &'static [&'static str],
    pub required_capabilities: &'static [&'static str],
    pub expected_capabilities: &'static [&'static str],
    /// Capabilities that are security-sensitive and not normally needed by this category.
    pub unexpected_capabilities: &'static [&'static str],
}

const SENSITIVE_FOR_SOFTWARE_DEVICES: &[&str] = &[
    "cap:physical_memory_access",
    "cap:mdl_memory_mapping",
    "cap:cross_process_memory",
    "cap:process_thread_control",
    "cap:apc_injection",
    "cap:process_monitor_callbacks",
    "cap:token_privilege",
    "cap:driver_loading",
    "cap:dynamic_routine_resolution",
    "cap:hardware_port_io",
    "cap:bus_configuration_access",
    "cap:msr_access",
    "cap:port_io",
    "cap:control_register_access",
    "cap:debug_register_access",
    "cap:descriptor_table_access",
    "cap:privileged_transition",
    "cap:syscall_instruction",
    "cap:virtualization_instructions",
    "cap:xcr_write",
    "cap:file_system_access",
    "cap:registry_write",
    "cap:system_information_query",
    "cap:device_stack_attach",
    "cap:interrupt_flag_control",
    "cap:cache_tlb_control",
];

pub const TEMPLATES: &[Template] = &[
    Template {
        id: "kernel/wdm/control-device",
        title: "WDM software-only control-device driver (IOCTL interface)",
        maturity: "implemented",
        description: "Legacy NT-style driver that creates a named device object and symbolic link in DriverEntry and serves DeviceIoControl requests. No hardware, no device stack. This is the category of most third-party utility drivers, including many known-vulnerable ones.",
        execution_mode: "kernel",
        framework: "wdm",
        architectural_role: "control_device",
        required_roles: &["entry_initialization", "dispatch:IRP_MJ_DEVICE_CONTROL"],
        expected_roles: &[
            "dispatch:IRP_MJ_CREATE",
            "dispatch:IRP_MJ_CLOSE",
            "unload_routine",
        ],
        required_capabilities: &["cap:device_interface", "cap:irp_processing"],
        expected_capabilities: &[
            "cap:pool_memory",
            "cap:synchronization",
            "cap:runtime_support",
            "cap:debug_output",
            "cap:registry_read",
            "cap:object_manager",
            "cap:security_descriptor",
            "cap:diagnostics_tracing",
        ],
        unexpected_capabilities: SENSITIVE_FOR_SOFTWARE_DEVICES,
    },
    Template {
        id: "kernel/wdm/upper-filter",
        title: "WDM upper/lower filter driver (stub template)",
        maturity: "stub",
        description: "PnP filter attached to a device stack in AddDevice that forwards IRPs. Schema only: not evaluated in depth by this POC.",
        execution_mode: "kernel",
        framework: "wdm",
        architectural_role: "filter",
        required_roles: &["entry_initialization"],
        expected_roles: &["add_device_candidate", "dispatch:IRP_MJ_PNP"],
        required_capabilities: &["cap:device_stack_attach", "cap:irp_processing"],
        expected_capabilities: &[
            "cap:device_interface",
            "cap:pnp_power",
            "cap:pool_memory",
            "cap:synchronization",
            "cap:runtime_support",
        ],
        unexpected_capabilities: &[
            "cap:physical_memory_access",
            "cap:cross_process_memory",
            "cap:process_thread_control",
            "cap:apc_injection",
            "cap:token_privilege",
            "cap:driver_loading",
            "cap:msr_access",
            "cap:port_io",
            "cap:control_register_access",
            "cap:debug_register_access",
            "cap:descriptor_table_access",
            "cap:virtualization_instructions",
        ],
    },
];

pub fn template_by_id(id: &str) -> Option<&'static Template> {
    TEMPLATES.iter().find(|t| t.id == id)
}

fn has_import(ev: &BinaryEvidence, names: &[&str]) -> Vec<String> {
    ev.imports
        .iter()
        .filter(|i| i.name.as_deref().is_some_and(|n| names.contains(&n)))
        .map(|i| i.id.clone())
        .collect()
}

fn has_dll(ev: &BinaryEvidence, dlls: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ev
        .imports
        .iter()
        .filter(|i| dlls.contains(&i.dll.as_str()))
        .map(|i| format!("dll:{}", i.dll))
        .collect();
    v.dedup();
    v
}

pub fn classify(ev: &BinaryEvidence, canon: &CanonicalRepr) -> Classification {
    let kernel_dlls = has_dll(
        ev,
        &["ntoskrnl.exe", "hal.dll", "ntkrnlpa.exe", "ntkrnlmp.exe"],
    );
    let native = ev.header.subsystem == 1;
    let user = matches!(ev.header.subsystem, 2 | 3);
    let execution_mode = if native && !kernel_dlls.is_empty() {
        let mut b = vec!["hdr:subsystem".to_string()];
        b.extend(kernel_dlls.iter().cloned());
        inferred("kernel", "high", b)
    } else if native {
        inferred(
            "unknown",
            "low",
            vec!["hdr:subsystem".into(), "no kernel image imports".into()],
        )
    } else if user {
        inferred("user", "high", vec!["hdr:subsystem".into()])
    } else {
        inferred("unknown", "none", vec!["hdr:subsystem".into()])
    };

    let kmdf = has_dll(ev, &["wdfldr.sys"]);
    let umdf = ev.imports.iter().any(|i| i.dll.starts_with("wudf"));
    let is_dll = ev.header.coff_characteristics & 0x2000 != 0;
    let framework = match execution_mode.value.as_str() {
        "kernel" if !kmdf.is_empty() => inferred("kmdf", "high", kmdf.clone()),
        "kernel" => inferred(
            "wdm",
            "medium",
            vec!["kernel image without WDF loader import".into()],
        ),
        "user" if umdf && is_dll => inferred(
            "umdf",
            "medium",
            has_dll(ev, &["wudfx02000.dll", "wudfplatform.dll"]),
        ),
        "user" => inferred(
            "not_a_driver",
            "medium",
            vec!["user-mode image without UMDF markers".into()],
        ),
        _ => inferred("unknown", "none", vec![]),
    };

    let minifilter = has_import(ev, &["FltRegisterFilter"]);
    let attach = has_import(
        ev,
        &[
            "IoAttachDeviceToDeviceStack",
            "IoAttachDeviceToDeviceStackSafe",
            "IoAttachDevice",
        ],
    );
    let bus = has_import(
        ev,
        &["IoInvalidateDeviceRelations", "IoReportDetectedDevice"],
    );
    let symlink = has_import(
        ev,
        &["IoCreateSymbolicLink", "IoCreateUnprotectedSymbolicLink"],
    );
    let create_dev = has_import(
        ev,
        &[
            "IoCreateDevice",
            "IoCreateDeviceSecure",
            "WdmlibIoCreateDeviceSecure",
        ],
    );
    let has_major = |n: &str| {
        canon
            .dispatch
            .entries
            .iter()
            .find(|e| e.name == n)
            .map(|e| e.evidence.clone())
    };
    let ioctl = has_major("IRP_MJ_DEVICE_CONTROL");
    let pnp = has_major("IRP_MJ_PNP");
    let architectural_role = if execution_mode.value != "kernel" {
        inferred("not_applicable", "medium", vec![])
    } else if !minifilter.is_empty() {
        inferred("minifilter", "high", minifilter)
    } else if !attach.is_empty() {
        let mut b = attach;
        if let Some(a) = &canon.dispatch.add_device_candidate {
            b.push(a.clone());
        }
        inferred("filter", "medium", b)
    } else if !bus.is_empty() {
        inferred("bus", "low", bus)
    } else if !create_dev.is_empty() && !symlink.is_empty() && ioctl.is_some() {
        let mut b = create_dev;
        b.extend(symlink);
        b.extend(ioctl);
        inferred("control_device", "medium", b)
    } else if pnp.is_some() {
        inferred("function", "low", pnp.into_iter().collect())
    } else {
        inferred("unknown", "none", vec![])
    };

    let cat = |dlls: &[&str]| has_dll(ev, dlls);
    let functional_category = if execution_mode.value != "kernel" {
        inferred("not_applicable", "medium", vec![])
    } else if let Some((name, b)) = [
        (
            "networking",
            cat(&["ndis.sys", "netio.sys", "fwpkclnt.sys", "tdi.sys"]),
        ),
        (
            "storage",
            cat(&[
                "storport.sys",
                "scsiport.sys",
                "classpnp.sys",
                "ataport.sys",
            ]),
        ),
        ("audio", cat(&["portcls.sys", "ks.sys", "drmk.sys"])),
        (
            "usb",
            cat(&["usbd.sys", "ucx01000.sys", "usbport.sys", "usbccgp.sys"]),
        ),
        (
            "graphics",
            cat(&["dxgkrnl.sys", "videoprt.sys", "dxgmms2.sys"]),
        ),
        ("filesystem_filter", cat(&["fltmgr.sys"])),
        (
            "hid_peripheral",
            cat(&[
                "hidclass.sys",
                "hidparse.sys",
                "kbdclass.sys",
                "mouclass.sys",
            ]),
        ),
    ]
    .into_iter()
    .find(|(_, b)| !b.is_empty())
    {
        inferred(name, "medium", b)
    } else if architectural_role.value == "control_device" {
        let dlls: BTreeSet<&str> = ev.imports.iter().map(|i| i.dll.as_str()).collect();
        let only_core = dlls
            .iter()
            .all(|d| matches!(*d, "ntoskrnl.exe" | "hal.dll"));
        if only_core {
            inferred(
                "software_only",
                "medium",
                vec!["imports limited to ntoskrnl.exe/hal.dll".into()],
            )
        } else {
            inferred("unknown", "low", vec![])
        }
    } else {
        inferred("unknown", "none", vec![])
    };

    let unknown_meta = || {
        inferred(
            "unknown",
            "none",
            vec!["version resource not parsed in this POC; supply via reference metadata".into()],
        )
    };
    let path = format!(
        "{}/{}/{}/{}",
        execution_mode.value, framework.value, architectural_role.value, functional_category.value
    );
    let template = TEMPLATES
        .iter()
        .find(|t| {
            t.execution_mode == execution_mode.value
                && t.framework == framework.value
                && t.architectural_role == architectural_role.value
        })
        .map(|t| t.id.to_string());
    Classification {
        execution_mode,
        framework,
        architectural_role,
        functional_category,
        manufacturer: unknown_meta(),
        product_family: unknown_meta(),
        version: unknown_meta(),
        path,
        template,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TemplateCheck {
    pub template: Option<String>,
    pub maturity: Option<String>,
    pub missing_required_roles: Vec<String>,
    pub missing_expected_roles: Vec<String>,
    pub missing_required_capabilities: Vec<String>,
    pub unexpected_capabilities_present: Vec<String>,
    pub unlisted_capabilities: Vec<String>,
    pub conforms: bool,
    pub notes: Vec<String>,
}

pub fn check_template(canon: &CanonicalRepr) -> TemplateCheck {
    let tid = canon
        .classification
        .as_ref()
        .and_then(|c| c.template.clone());
    let Some(t) = tid.as_deref().and_then(template_by_id) else {
        return TemplateCheck {
            template: None,
            maturity: None,
            missing_required_roles: vec![],
            missing_expected_roles: vec![],
            missing_required_capabilities: vec![],
            unexpected_capabilities_present: vec![],
            unlisted_capabilities: vec![],
            conforms: false,
            notes: vec![
                "no template applies to this classification; conformance not evaluated".into(),
            ],
        };
    };
    let roles = canon.role_set();
    let caps = canon.capability_ids();
    let missing = |want: &[&str], have: &BTreeSet<String>| -> Vec<String> {
        want.iter()
            .filter(|w| !have.contains(**w))
            .map(|w| w.to_string())
            .collect()
    };
    let missing_required_roles = missing(t.required_roles, &roles);
    let missing_expected_roles = missing(t.expected_roles, &roles);
    let missing_required_capabilities = missing(t.required_capabilities, &caps);
    let unexpected: Vec<String> = caps
        .iter()
        .filter(|c| t.unexpected_capabilities.contains(&c.as_str()))
        .cloned()
        .collect();
    let listed: BTreeSet<&str> = t
        .required_capabilities
        .iter()
        .chain(t.expected_capabilities)
        .chain(t.unexpected_capabilities)
        .copied()
        .collect();
    let unlisted: Vec<String> = caps
        .iter()
        .filter(|c| !listed.contains(c.as_str()))
        .cloned()
        .collect();
    let conforms = missing_required_roles.is_empty()
        && missing_required_capabilities.is_empty()
        && unexpected.is_empty();
    let mut notes = vec![];
    if t.maturity != "implemented" {
        notes.push(format!(
            "template {} is a {} and not validated",
            t.id, t.maturity
        ));
    }
    TemplateCheck {
        template: Some(t.id.into()),
        maturity: Some(t.maturity.into()),
        missing_required_roles,
        missing_expected_roles,
        missing_required_capabilities,
        unexpected_capabilities_present: unexpected,
        unlisted_capabilities: unlisted,
        conforms,
        notes,
    }
}
