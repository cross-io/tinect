//! Declarative network-plan rendering and operator-configured hooks.

use super::PlatformError;
use crate::config::TunConfig;
use std::process::Command;

/// A reviewable network-change plan. Applying it requires root privileges.
pub fn network_plan(
    tun: &TunConfig,
    managed_routes: bool,
    forwarded_exit: bool,
    direct: Option<(Option<u32>, u16)>,
    post_up: Option<&[String]>,
    require_root: bool,
) -> Result<Vec<Vec<String>>, PlatformError> {
    if !tun.enabled {
        return Ok(Vec::new());
    }
    if require_root && super::effective_uid() != 0 {
        return Err(PlatformError::Permission);
    }
    let mut plan = super::imp::plan_steps(tun, managed_routes, forwarded_exit, direct);
    if let Some(commands) = post_up {
        for command in commands {
            plan.push(vec!["/bin/sh".into(), "-ec".into(), command.clone()]);
        }
    }
    Ok(plan)
}

/// Runs configured lifecycle hooks in order. Their side effects remain owned
/// by the operator; failures are collected so cleanup commands all run.
pub fn run_lifecycle_hooks(
    commands: &[String],
    tun_name: &str,
    phase: &str,
) -> Result<(), PlatformError> {
    let mut failures = Vec::new();
    for command in commands {
        match Command::new("/bin/sh")
            .args(["-ec", command])
            .env("TINECT_TUN", tun_name)
            .status()
        {
            Ok(status) if status.success() => {}
            Ok(status) => failures.push(format!("{command:?} exited with {status}")),
            Err(error) => failures.push(format!("{command:?}: {error}")),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(PlatformError::Command(format!(
            "{phase}: {}",
            failures.join("; ")
        )))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::test_tun;

    #[test]
    fn disabled_tun_has_no_network_plan() {
        let tun = TunConfig {
            enabled: false,
            ..test_tun("", &[])
        };
        let hooks = ["touch should-not-run".into()];
        let plan = network_plan(&tun, true, true, None, Some(&hooks), true).unwrap();
        assert!(plan.is_empty());
    }

    #[test]
    fn network_plan_lists_post_up_without_executing_it() {
        let tun = test_tun("utun7", &["100.64.0.10/32"]);
        let hooks = ["touch should-not-run".into(), "echo second".into()];
        let plan = network_plan(&tun, false, false, None, Some(&hooks), false).unwrap();
        assert_eq!(
            plan.last(),
            Some(&vec!["/bin/sh".into(), "-ec".into(), "echo second".into()])
        );
    }

    #[test]
    fn lifecycle_hooks_run_in_order_and_report_failures() {
        run_lifecycle_hooks(
            &["test \"$TINECT_TUN\" = \"tinect0\"".into(), "true".into()],
            "tinect0",
            "post-up",
        )
        .unwrap();
        let error = run_lifecycle_hooks(
            &["false".into(), "echo later".into()],
            "tinect0",
            "pre-down",
        )
        .unwrap_err();
        assert!(error.to_string().contains("pre-down"));
        assert!(error.to_string().contains("false"));
    }
}
