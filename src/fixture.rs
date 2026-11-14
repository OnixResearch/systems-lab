//! Authored development fixture; no runtime, host, or model measurements.

use crate::{Scenario, Task};

pub fn shared_serving() -> Scenario {
    let tasks = ["campaign-a", "campaign-b"]
        .into_iter()
        .flat_map(|campaign| {
            (0..6).map(move |index| Task {
                id: format!("{campaign}-{index}"),
                campaign: campaign.into(),
                arrival_tick: 0,
                service_ticks: 3,
            })
        })
        .collect();
    Scenario {
        id: "shared-serving-v1".into(),
        worker_slots: 4,
        service_slots: 1,
        queue_capacity: 1,
        retry_delay_ticks: 1,
        max_attempts: 64,
        horizon_ticks: 64,
        tasks,
    }
}
