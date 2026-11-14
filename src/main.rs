//! Imperative shell: CLI parsing, report serialization, filesystem effects.

use std::env;
use std::fmt::Write as FmtWrite;
use std::fs::{self, OpenOptions};
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use systems_lab::{compare, fixture, ArmResult, Population, Scenario};

const HELP: &str = "Systems Lab: synthetic shared-serving comparison\n\nUsage:\n  systems-lab benchmark --out NEW_DIRECTORY\n  systems-lab --help\n\nThe output directory must not exist; its parent must exist.\nWrites inputs.json, results.json, summary.md, then COMPLETE.\nAll timing is simulated logical ticks, not physical latency.\nNo real runtime, GPU, model, or independent task-result checker is used.\n";

enum Command {
    Help,
    Benchmark(PathBuf),
}

fn parse(args: &[String]) -> Result<Command, String> {
    match args {
        [arg] if arg == "--help" || arg == "-h" => Ok(Command::Help),
        [command, flag, path]
            if command == "benchmark"
                && flag == "--out"
                && !path.is_empty()
                && !path.starts_with('-') =>
        {
            Ok(Command::Benchmark(PathBuf::from(path)))
        }
        _ => Err("expected `benchmark --out NEW_DIRECTORY` or `--help`".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    let command = match parse(&args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("{error}\n\n{HELP}");
            return ExitCode::from(2);
        }
    };
    match command {
        Command::Help => {
            print!("{HELP}");
            ExitCode::SUCCESS
        }
        Command::Benchmark(path) => match benchmark(&path) {
            Ok(summary) => {
                print!("{summary}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("systems-lab: {error}");
                ExitCode::FAILURE
            }
        },
    }
}

fn benchmark(path: &Path) -> Result<String, String> {
    let scenario = fixture::shared_serving();
    let results = compare(&scenario)?;
    let inputs = input_json(&scenario);
    let report = report_json(&scenario, &results);
    let summary = summary_markdown(&results);
    fs::create_dir(path).map_err(|error| {
        format!(
            "cannot create new output directory {}: {error}",
            path.display()
        )
    })?;
    for (name, content) in [
        ("inputs.json", inputs.as_str()),
        ("results.json", report.as_str()),
        ("summary.md", summary.as_str()),
    ] {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path.join(name))
            .map_err(|error| format!("incomplete output at {}: {error}", path.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|error| format!("incomplete output at {}: {error}", path.display()))?;
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path.join("COMPLETE"))
        .map_err(|error| format!("incomplete output at {}: {error}", path.display()))?;
    Ok(summary)
}

fn quoted(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch <= '\u{1f}' => {
                write!(out, "\\u{:04x}", ch as u32).expect("String write");
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn optional(value: Option<u64>) -> String {
    value.map_or_else(|| "null".into(), |number| number.to_string())
}

fn input_json(scenario: &Scenario) -> String {
    let tasks: Vec<_> = scenario
        .tasks
        .iter()
        .map(|task| {
            format!(
                "{{\"id\":{},\"campaign\":{},\"arrival_tick\":{},\"service_ticks\":{}}}",
                quoted(&task.id),
                quoted(&task.campaign),
                task.arrival_tick,
                task.service_ticks
            )
        })
        .collect();
    format!("{{\"schema\":\"systems-lab.inputs.v1\",\"scenario_id\":{},\"worker_slots\":{},\"service_slots\":{},\"queue_capacity\":{},\"retry_delay_ticks\":{},\"max_attempts\":{},\"horizon_ticks\":{},\"tasks\":[{}]}}\n",
        quoted(&scenario.id), scenario.worker_slots, scenario.service_slots, scenario.queue_capacity,
        scenario.retry_delay_ticks, scenario.max_attempts, scenario.horizon_ticks, tasks.join(",\n"))
}

fn population_json(p: &Population) -> String {
    format!("{{\"planned\":{},\"completed\":{},\"failed\":{},\"unfinished\":{},\"unfinished_pending\":{},\"unfinished_queued\":{},\"unfinished_running\":{},\"attempts\":{},\"rejections\":{},\"admitted\":{},\"admission_wait_sum_ticks\":{},\"started\":{},\"queue_wait_sum_ticks\":{},\"latency_sum_ticks\":{},\"first_completion_tick\":{},\"last_completion_tick\":{}}}",
        p.planned, p.completed, p.failed, p.unfinished, p.unfinished_pending, p.unfinished_queued, p.unfinished_running, p.attempts, p.rejections,
        p.admitted, p.admission_wait_sum_ticks, p.started, p.queue_wait_sum_ticks, p.latency_sum_ticks,
        optional(p.first_completion_tick), optional(p.last_completion_tick))
}

fn report_json(scenario: &Scenario, results: &[ArmResult]) -> String {
    let arms: Vec<_> = results.iter().map(|arm| {
        let campaigns: Vec<_> = arm.campaigns.iter().map(|campaign| format!(
            "{{\"campaign\":{},\"population\":{}}}", quoted(&campaign.campaign), population_json(&campaign.population)
        )).collect();
        let tasks: Vec<_> = arm.tasks.iter().map(|result| format!(
            "{{\"id\":{},\"campaign\":{},\"arrival_tick\":{},\"service_ticks\":{},\"status\":{},\"attempts\":{},\"rejections\":{},\"admitted_tick\":{},\"started_tick\":{},\"completed_tick\":{},\"admission_wait_ticks\":{},\"service_queue_wait_ticks\":{},\"latency_ticks\":{}}}",
            quoted(&result.task.id), quoted(&result.task.campaign), result.task.arrival_tick,
            result.task.service_ticks, quoted(result.status.name()), result.attempts, result.rejections,
            optional(result.admitted_tick), optional(result.started_tick), optional(result.completed_tick),
            optional(result.admission_wait()), optional(result.service_queue_wait()), optional(result.latency())
        )).collect();
        format!("{{\"policy\":{},\"observation_end_tick\":{},\"makespan_ticks\":{},\"peak_occupied_workers\":{},\"peak_in_service\":{},\"peak_queued\":{},\"population\":{},\"campaigns\":[{}],\"tasks\":[{}]}}",
            quoted(arm.policy.name()), arm.observation_end_tick, optional(arm.makespan_ticks),
            arm.peak_occupied_workers, arm.peak_in_service, arm.peak_queued,
            population_json(&arm.population), campaigns.join(",\n"), tasks.join(",\n"))
    }).collect();
    format!("{{\"schema\":\"systems-lab.report.v1\",\"scenario_id\":{},\"package_version\":{},\"source_revision\":null,\"source_revision_status\":\"not_recorded\",\"measurement_scope\":\"deterministic simulated logical ticks; no physical or task-output-quality measurement\",\"capacity_observation\":\"exact current modeled state\",\"arms\":[{}]}}\n",
        quoted(&scenario.id), quoted(env!("CARGO_PKG_VERSION")), arms.join(",\n"))
}

fn ratio(sum: u64, count: usize) -> String {
    if count == 0 {
        "n/a (0 eligible)".into()
    } else {
        format!("{sum}/{count}")
    }
}

fn summary_markdown(results: &[ArmResult]) -> String {
    let mut text = String::from("# Systems Lab synthetic shared-serving report\n\nAll durations are logical ticks in an authored deterministic development model.\n\n| Policy | Completed/planned | Failed | Unfinished | Attempts | Rejections | Makespan (ticks) |\n| --- | --- | --- | --- | --- | --- | --- |\n");
    for arm in results {
        writeln!(
            text,
            "| {} | {}/{} | {} | {} | {} | {} | {} |",
            arm.policy.name(),
            arm.population.completed,
            arm.population.planned,
            arm.population.failed,
            arm.population.unfinished,
            arm.population.attempts,
            arm.population.rejections,
            arm.makespan_ticks
                .map_or_else(|| "undefined (not all completed)".into(), |n| n.to_string())
        )
        .expect("String write");
    }
    text.push_str("\n## Campaign observations\n\nMean fields are exact sum/count fractions, not percentages.\n\n| Policy | Campaign | Completed/planned | Mean admission wait | Mean service queue wait | Mean completion latency | First completion | Last completion |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for arm in results {
        for campaign in &arm.campaigns {
            let p = &campaign.population;
            writeln!(
                text,
                "| {} | {} | {}/{} | {} | {} | {} | {} | {} |",
                arm.policy.name(),
                campaign.campaign,
                p.completed,
                p.planned,
                ratio(p.admission_wait_sum_ticks, p.admitted),
                ratio(p.queue_wait_sum_ticks, p.started),
                ratio(p.latency_sum_ticks, p.completed),
                optional(p.first_completion_tick),
                optional(p.last_completion_tick)
            )
            .expect("String write");
        }
    }
    text.push_str("\nAdmission wait is measured only for admitted tasks; service queue wait only for started tasks; completion latency only for completed tasks. Failed/unfinished tasks stay in the population and raw rows. Makespan is defined only when every planned task completes, from origin tick zero. A completion at the horizon is counted; no new request is dispatched at the horizon.\n\nCapacity-aware policies use exact current modeled capacity. Admission rejection is instantaneous in this model, releases the worker immediately, and costs one recorded attempt; retries wait at least the configured delay. This does not measure real backpressure, CPU cost, stale telemetry, or serving overhead. The fixed arm can issue several instantaneous rejected attempts within one tick.\n\nCompletion means a simulated service duration elapsed. It is not independent validation of a useful task output. No Kiln, Lattice, Molten, model server, GPU, or fault runner was executed. These observations do not rank production schedulers or establish general fairness or physical throughput. Round-robin rotates campaign task admissions; it does not equalize service time.\n\n`inputs.json` retains the complete common scenario; `results.json` retains every task and campaign. Suite/package labels are not content hashes; source revision is explicitly unrecorded. Presence of the empty `COMPLETE` marker means the artifact set was published, not that every task completed or produced correct output.\n");
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialization_handles_control_characters_and_unicode() {
        assert_eq!(quoted("\"\\\n\u{0000}é"), "\"\\\"\\\\\\n\\u0000é\"");
        assert_eq!(optional(None), "null");
    }

    #[test]
    fn invalid_arguments_are_rejected() {
        for arguments in [
            vec!["benchmark", "--out", "x", "extra"],
            vec!["benchmark", "--out", "--bad"],
        ] {
            assert!(parse(&arguments.into_iter().map(String::from).collect::<Vec<_>>()).is_err());
        }
    }
}
