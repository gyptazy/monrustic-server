//! Services of active hosts: their results are reported by the Monrustic agent.

use async_trait::async_trait;

use super::{CheckContext, CheckPlugin, CheckResult, PluginInfo};

pub struct AgentCheck;

#[async_trait]
impl CheckPlugin for AgentCheck {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: crate::agents::AGENT_CHECK.into(),
            name: "Agent".into(),
            description: "Result reported by the Monrustic agent of an active host: a built-in check or a plugin \
                          (PLUGIN_NAME) on the agent. The service name must match the name the agent reports; \
                          services are also created automatically when the agent reports them."
                .into(),
            kind: "agent",
            params: vec![],
        }
    }

    async fn run(&self, _ctx: &CheckContext<'_>) -> CheckResult {
        CheckResult::unknown("reported by the Monrustic agent; the host must use active monitoring")
    }
}
