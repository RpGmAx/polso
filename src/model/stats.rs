//! Rates, totals and history per program, built from the probe's reports.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use super::program::{self, ProgramId};
use super::proto::{Listen, ProcessInfo, Proto, Report};

pub const HISTORY: usize = 3_600;
pub const SPARKLINE: usize = 60;
pub const IDLE_MS: u64 = 10_000;
pub const CLOSED_KEPT_MS: u64 = 5 * 60_000;

/// Bytes per second at a moment.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Point {
    pub at_ms: u64,
    pub tx: f64,
    pub rx: f64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Span {
    #[default]
    Minute,
    TenMinutes,
    Hour,
}

impl Span {
    pub fn seconds(self) -> u64 {
        match self {
            Span::Minute => 60,
            Span::TenMinutes => 600,
            Span::Hour => 3_600,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProgramView {
    pub id: ProgramId,
    pub rate: Point,
    pub total_tx: u64,
    pub total_rx: u64,
    pub idle: bool,
    pub sparkline: Vec<Point>,
    pub pids: Vec<u32>,
}

#[derive(Clone, Debug)]
pub struct Connection {
    pub id: u64,
    pub pid: u32,
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub rate: Point,
    pub total_tx: u64,
    pub total_rx: u64,
    pub closed_at: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct ProgramDetail {
    pub id: ProgramId,
    pub history: Vec<Point>,
    pub total_tx: u64,
    pub total_rx: u64,
    pub connections: Vec<Connection>,
    pub listening: Vec<Listen>,
    pub processes: Vec<ProcessInfo>,
}

struct FlowState {
    program: String,
    pid: u32,
    proto: Proto,
    local: SocketAddr,
    remote: SocketAddr,
    total_tx: u64,
    total_rx: u64,
    rate: Point,
    closed_at: Option<u64>,
}

struct ProgramState {
    id: ProgramId,
    history: VecDeque<Point>,
    total_tx: u64,
    total_rx: u64,
    last_active: u64,
}

#[derive(Default)]
pub struct Stats {
    now: u64,
    last_at: Option<u64>,
    loopback: bool,
    processes: HashMap<u32, ProcessInfo>,
    flows: HashMap<u64, FlowState>,
    /// The flows of each program, so that a frame never scans every flow per program.
    members: HashMap<String, HashSet<u64>>,
    programs: HashMap<String, ProgramState>,
    global: VecDeque<Point>,
    listening: Vec<Listen>,
    untracked: u64,
}

fn push(history: &mut VecDeque<Point>, point: Point) {
    if history.len() == HISTORY {
        history.pop_front();
    }
    history.push_back(point);
}

impl Stats {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loopback traffic is counted from now on, or no longer.
    pub fn set_loopback(&mut self, show: bool) {
        self.loopback = show;
    }

    pub fn apply(&mut self, report: &Report) {
        // Bytes are spread over the time since the last report; a clock going back counts as 1 s.
        let elapsed = match self.last_at {
            Some(last) if report.at_ms > last => (report.at_ms - last).max(250),
            _ => 1_000,
        };
        let seconds = elapsed as f64 / 1_000.0;
        self.now = report.at_ms;
        self.last_at = Some(report.at_ms);
        self.untracked += report.untracked_bytes;
        for process in &report.processes {
            self.processes.insert(process.pid, process.clone());
        }
        if let Some(listening) = &report.listening {
            self.listening = listening.clone();
            // A program that only listens is shown too, among the idle ones.
            let known: Vec<u32> = listening.iter().map(|l| l.pid).filter(|p| self.processes.contains_key(p)).collect();
            for pid in known {
                self.ensure_program(pid, 0);
            }
        }

        let mut moved: HashMap<String, (u64, u64)> = HashMap::new();
        let loopback = self.loopback;
        for flow in report.flows.iter().filter(|f| loopback || !super::proto::is_loopback(f)) {
            if !self.flows.contains_key(&flow.id) {
                // Without the password every connection is reported, quiet ones included.
                let key = self.ensure_program(flow.pid, if flow.tx + flow.rx > 0 { report.at_ms } else { 0 });
                self.members.entry(key.clone()).or_default().insert(flow.id);
                self.flows.insert(
                    flow.id,
                    FlowState {
                        program: key,
                        pid: flow.pid,
                        proto: flow.proto,
                        local: flow.local,
                        remote: flow.remote,
                        total_tx: 0,
                        total_rx: 0,
                        rate: Point::default(),
                        closed_at: None,
                    },
                );
            }
            let state = self.flows.get_mut(&flow.id).expect("inserted above");
            state.total_tx += flow.tx;
            state.total_rx += flow.rx;
            if flow.tx + flow.rx > 0 {
                state.closed_at = None;
            }
            state.rate = Point { at_ms: report.at_ms, tx: flow.tx as f64 / seconds, rx: flow.rx as f64 / seconds };
            let sum = moved.entry(state.program.clone()).or_default();
            sum.0 += flow.tx;
            sum.1 += flow.rx;
        }
        for flow in self.flows.values_mut() {
            if flow.rate.at_ms != report.at_ms {
                flow.rate = Point { at_ms: report.at_ms, ..Point::default() };
            }
        }
        for id in &report.closed {
            if let Some(flow) = self.flows.get_mut(id) {
                flow.closed_at.get_or_insert(report.at_ms);
            }
        }
        let members = &mut self.members;
        self.flows.retain(|id, f| {
            let kept = f.closed_at.is_none_or(|at| report.at_ms.saturating_sub(at) <= CLOSED_KEPT_MS);
            if !kept && let Some(set) = members.get_mut(&f.program) {
                set.remove(id);
            }
            kept
        });

        let mut global = Point { at_ms: report.at_ms, ..Point::default() };
        for (key, program) in &mut self.programs {
            let (tx, rx) = moved.get(key).copied().unwrap_or_default();
            program.total_tx += tx;
            program.total_rx += rx;
            if tx + rx > 0 {
                program.last_active = report.at_ms;
            }
            let point = Point { at_ms: report.at_ms, tx: tx as f64 / seconds, rx: rx as f64 / seconds };
            if !program.id.relay {
                global.tx += point.tx;
                global.rx += point.rx;
            }
            if report.at_ms.saturating_sub(program.last_active) <= HISTORY as u64 * 1_000 {
                push(&mut program.history, point);
            } else {
                program.history.clear();
            }
        }
        push(&mut self.global, global);
    }

    fn ensure_program(&mut self, pid: u32, active_at: u64) -> String {
        let id = self.program_of(pid);
        let key = id.key.clone();
        self.programs.entry(key.clone()).or_insert_with(|| ProgramState {
            id,
            history: VecDeque::new(),
            total_tx: 0,
            total_rx: 0,
            last_active: active_at,
        });
        key
    }

    fn program_of(&self, pid: u32) -> ProgramId {
        let unknown = ProcessInfo { pid, ..Default::default() };
        let process = self.processes.get(&pid).unwrap_or(&unknown);
        let mut ancestors = Vec::new();
        let mut parent = process.ppid;
        while let Some(p) = self.processes.get(&parent) {
            if ancestors.len() == 32 || p.pid == process.pid {
                break;
            }
            ancestors.push(p);
            parent = p.ppid;
        }
        program::of(process, &ancestors)
    }

    pub fn programs(&self) -> Vec<ProgramView> {
        self.programs
            .values()
            .map(|p| {
                let mut pids: Vec<u32> =
                    self.flows_of(&p.id.key).filter(|(_, f)| f.closed_at.is_none()).map(|(_, f)| f.pid).collect();
                pids.sort_unstable();
                pids.dedup();
                ProgramView {
                    id: p.id.clone(),
                    rate: p.history.back().filter(|pt| pt.at_ms == self.now).copied().unwrap_or_default(),
                    total_tx: p.total_tx,
                    total_rx: p.total_rx,
                    idle: self.now.saturating_sub(p.last_active) > IDLE_MS,
                    sparkline: p.history.iter().skip(p.history.len().saturating_sub(SPARKLINE)).copied().collect(),
                    pids,
                }
            })
            .collect()
    }

    /// The sum of all programs except relays, over the span.
    pub fn global(&self, span: Span) -> Vec<Point> {
        let from = self.now.saturating_sub(span.seconds() * 1_000);
        self.global.iter().filter(|p| p.at_ms > from).copied().collect()
    }

    pub fn program(&self, key: &str) -> Option<ProgramDetail> {
        let p = self.programs.get(key)?;
        let mut connections: Vec<Connection> = self
            .flows_of(key)
            .map(|(id, f)| Connection {
                id,
                pid: f.pid,
                proto: f.proto,
                local: f.local,
                remote: f.remote,
                rate: f.rate,
                total_tx: f.total_tx,
                total_rx: f.total_rx,
                closed_at: f.closed_at,
            })
            .collect();
        connections.sort_by_key(|c| c.id);
        let belongs = |pid: u32| self.processes.contains_key(&pid) && self.program_of(pid).key == key;
        let mut processes: Vec<ProcessInfo> = self.processes.values().filter(|p| belongs(p.pid)).cloned().collect();
        processes.sort_by_key(|p| p.pid);
        Some(ProgramDetail {
            id: p.id.clone(),
            history: p.history.iter().copied().collect(),
            total_tx: p.total_tx,
            total_rx: p.total_rx,
            connections,
            listening: self.listening.iter().filter(|l| belongs(l.pid)).cloned().collect(),
            processes,
        })
    }

    /// The servers a program's connections go to, each with its connection.
    pub fn remotes(&self, key: &str) -> Vec<(u64, IpAddr)> {
        self.flows_of(key).map(|(id, f)| (id, f.remote.ip())).collect()
    }

    fn flows_of<'a>(&'a self, key: &str) -> impl Iterator<Item = (u64, &'a FlowState)> + 'a {
        self.members.get(key).into_iter().flatten().filter_map(|id| Some((*id, self.flows.get(id)?)))
    }

    /// The program a process belongs to, as the list shows it.
    pub fn program_key(&self, pid: u32) -> String {
        self.program_of(pid).key
    }

    pub fn untracked(&self) -> u64 {
        self.untracked
    }

    pub fn process(&self, pid: u32) -> Option<&ProcessInfo> {
        self.processes.get(&pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::proto::FlowDelta;

    #[test]
    fn a_process_names_its_program() {
        let mut stats = Stats::new();
        let mut report = Report { at_ms: 1_000, processes: vec![process(10, 1, "/usr/bin/curl")], ..Report::default() };
        report.flows.push(FlowDelta { id: 1, pid: 10, proto: Proto::Tcp, local: "10.0.0.2:5000".parse().unwrap(), remote: "1.2.3.4:443".parse().unwrap(), tx: 1, rx: 1 });
        stats.apply(&report);
        let key = stats.program_key(10);
        assert_eq!(stats.programs()[0].id.key, key);
    }

    fn process(pid: u32, start_time: u64, exe: &str) -> ProcessInfo {
        ProcessInfo { pid, start_time, exe: exe.into(), cmdline: vec![exe.into()], cgroup: "/user.slice".into(), ..Default::default() }
    }

    fn flow(id: u64, pid: u32, remote: &str, tx: u64, rx: u64) -> FlowDelta {
        FlowDelta {
            id,
            pid,
            proto: Proto::Tcp,
            local: "192.168.1.10:50000".parse().unwrap(),
            remote: remote.parse().unwrap(),
            tx,
            rx,
        }
    }

    fn report(at_ms: u64, processes: Vec<ProcessInfo>, flows: Vec<FlowDelta>) -> Report {
        Report { at_ms, processes, flows, ..Default::default() }
    }

    fn view<'a>(views: &'a [ProgramView], label: &str) -> &'a ProgramView {
        views.iter().find(|v| v.id.label == label).unwrap_or_else(|| panic!("no {label}"))
    }

    #[test]
    fn two_reports_a_second_apart_give_the_rate() {
        let mut stats = Stats::new();
        stats.apply(&report(1_000, vec![process(10, 1, "/usr/bin/curl")], vec![flow(1, 10, "1.2.3.4:443", 100, 1_000)]));
        stats.apply(&report(2_000, vec![], vec![flow(1, 10, "1.2.3.4:443", 200, 5_000)]));
        let views = stats.programs();
        let curl = view(&views, "curl");
        assert_eq!((curl.rate.tx, curl.rate.rx), (200.0, 5_000.0));
        assert_eq!((curl.total_tx, curl.total_rx), (300, 6_000));
        assert_eq!(stats.global(Span::Minute).last().map(|p| p.rx), Some(5_000.0));
    }

    #[test]
    fn a_late_report_gives_no_spike_and_no_negative_rate() {
        let mut stats = Stats::new();
        stats.apply(&report(1_000, vec![process(10, 1, "/usr/bin/curl")], vec![flow(1, 10, "1.2.3.4:443", 0, 1_000)]));
        // 40 s of suspend: the bytes are spread over the 40 s.
        stats.apply(&report(41_000, vec![], vec![flow(1, 10, "1.2.3.4:443", 0, 40_000)]));
        assert_eq!(view(&stats.programs(), "curl").rate.rx, 1_000.0);
        // A clock going back counts as one second, never as a negative time.
        stats.apply(&report(30_000, vec![], vec![flow(1, 10, "1.2.3.4:443", 0, 500)]));
        let rate = view(&stats.programs(), "curl").rate;
        assert!(rate.rx >= 0.0 && rate.rx <= 500.0, "{rate:?}");
    }

    #[test]
    fn closed_connections_keep_their_bytes_and_leave_after_five_minutes() {
        let mut stats = Stats::new();
        stats.apply(&report(1_000, vec![process(10, 1, "/usr/bin/curl")], vec![flow(1, 10, "1.2.3.4:443", 10, 20)]));
        stats.apply(&Report { at_ms: 2_000, closed: vec![1], ..Default::default() });
        let detail = stats.program("exe:/usr/bin/curl").unwrap();
        assert_eq!(detail.connections[0].closed_at, Some(2_000));
        stats.apply(&Report { at_ms: 2_000 + CLOSED_KEPT_MS + 1_000, ..Default::default() });
        let detail = stats.program("exe:/usr/bin/curl").unwrap();
        assert!(detail.connections.is_empty());
        assert_eq!((detail.total_tx, detail.total_rx), (10, 20));
    }

    #[test]
    fn a_thousand_programs_list_and_search_quickly() {
        let mut stats = Stats::new();
        let processes = (0..1_000u32).map(|pid| process(pid + 10, 1, &format!("/usr/bin/p{pid}"))).collect();
        let flows = (0..50_000u64).map(|id| flow(id, (id % 1_000) as u32 + 10, &format!("10.0.{}.{}:443", id / 250, id % 250), 1, 1)).collect();
        stats.apply(&report(1_000, processes, flows));
        let start = std::time::Instant::now();
        let views = stats.programs();
        let remotes: usize = views.iter().map(|v| stats.remotes(&v.id.key).len()).sum();
        assert_eq!((views.len(), remotes), (1_000, 50_000));
        assert!(views.iter().all(|v| v.pids.len() == 1));
        assert!(start.elapsed() < std::time::Duration::from_millis(300), "{:?}", start.elapsed());
    }

    #[test]
    fn a_connection_without_bytes_leaves_its_program_idle() {
        let mut stats = Stats::new();
        stats.apply(&report(100_000, vec![process(10, 1, "/usr/bin/curl")], vec![flow(1, 10, "1.2.3.4:443", 0, 0)]));
        assert!(view(&stats.programs(), "curl").idle);
    }

    #[test]
    fn a_closed_peer_that_talks_again_is_open() {
        let mut stats = Stats::new();
        stats.apply(&report(1_000, vec![process(10, 1, "/usr/bin/curl")], vec![flow(1, 10, "1.2.3.4:443", 10, 20)]));
        stats.apply(&Report { at_ms: 2_000, closed: vec![1], ..Default::default() });
        stats.apply(&report(3_000, vec![], vec![flow(1, 10, "1.2.3.4:443", 5, 5)]));
        let detail = stats.program("exe:/usr/bin/curl").unwrap();
        assert_eq!(detail.connections[0].closed_at, None);
        assert_eq!((detail.total_tx, detail.total_rx), (15, 25));
    }

    #[test]
    fn idle_after_ten_seconds() {
        let mut stats = Stats::new();
        stats.apply(&report(1_000, vec![process(10, 1, "/usr/bin/curl")], vec![flow(1, 10, "1.2.3.4:443", 1, 1)]));
        stats.apply(&Report { at_ms: 1_000 + IDLE_MS - 1_000, ..Default::default() });
        assert!(!view(&stats.programs(), "curl").idle);
        stats.apply(&Report { at_ms: 1_000 + IDLE_MS + 1_000, ..Default::default() });
        assert!(view(&stats.programs(), "curl").idle);
    }

    #[test]
    fn history_keeps_one_hour() {
        let mut stats = Stats::new();
        stats.apply(&report(0, vec![process(10, 1, "/usr/bin/curl")], vec![]));
        for second in 1..=4_000u64 {
            stats.apply(&report(second * 1_000, vec![], vec![flow(1, 10, "1.2.3.4:443", 0, second)]));
        }
        let detail = stats.program("exe:/usr/bin/curl").unwrap();
        assert_eq!(detail.history.len(), HISTORY);
        assert_eq!(detail.history.last().unwrap().rx, 4_000.0);
        assert_eq!(stats.global(Span::Minute).len(), 60);
        assert_eq!(view(&stats.programs(), "curl").sparkline.len(), SPARKLINE);
    }

    #[test]
    fn a_reused_pid_is_a_new_process() {
        let mut stats = Stats::new();
        stats.apply(&report(1_000, vec![process(10, 1, "/usr/bin/curl")], vec![flow(1, 10, "1.2.3.4:443", 0, 100)]));
        stats.apply(&report(2_000, vec![process(10, 2, "/usr/bin/wget")], vec![flow(2, 10, "5.6.7.8:443", 0, 7)]));
        // The old flow still moves after the pid was given to someone else: it stays curl's.
        stats.apply(&report(3_000, vec![], vec![flow(1, 10, "1.2.3.4:443", 0, 50)]));
        let views = stats.programs();
        assert_eq!(view(&views, "curl").total_rx, 150);
        assert_eq!(view(&views, "wget").total_rx, 7);
    }

    #[test]
    fn loopback_only_when_asked() {
        let mut stats = Stats::new();
        let local = FlowDelta { local: "127.0.0.1:5000".parse().unwrap(), remote: "127.0.0.1:6000".parse().unwrap(), ..flow(1, 10, "127.0.0.1:6000", 5, 5) };
        stats.apply(&report(1_000, vec![process(10, 1, "/usr/bin/x")], vec![local.clone()]));
        assert!(stats.programs().iter().all(|v| v.total_tx == 0));
        stats.set_loopback(true);
        stats.apply(&report(2_000, vec![], vec![FlowDelta { id: 2, ..local }]));
        assert_eq!(view(&stats.programs(), "x").total_tx, 5);
    }

    #[test]
    fn relays_stay_out_of_the_global_sum() {
        let mut stats = Stats::new();
        let proxy = process(20, 1, "/usr/bin/docker-proxy");
        stats.apply(&report(1_000, vec![process(10, 1, "/usr/bin/curl"), proxy], vec![flow(1, 10, "1.2.3.4:443", 0, 100), flow(2, 20, "172.17.0.2:80", 0, 100)]));
        assert_eq!(stats.global(Span::Minute).last().unwrap().rx, 100.0);
        assert!(view(&stats.programs(), "docker-proxy").id.relay);
    }

    #[test]
    fn listening_ports_and_processes_in_the_detail() {
        let mut stats = Stats::new();
        let mut r = report(1_000, vec![process(10, 1, "/usr/bin/steam")], vec![]);
        r.listening = Some(vec![Listen { pid: 10, proto: Proto::Udp, port: 27036 }, Listen { pid: 99, proto: Proto::Tcp, port: 22 }]);
        stats.apply(&r);
        let detail = stats.program("exe:/usr/bin/steam").unwrap();
        assert_eq!(detail.listening, vec![Listen { pid: 10, proto: Proto::Udp, port: 27036 }]);
        assert_eq!(detail.processes.len(), 1);
        assert_eq!(stats.process(10).unwrap().exe, std::path::PathBuf::from("/usr/bin/steam"));
    }

    #[test]
    fn untracked_bytes_add_up() {
        let mut stats = Stats::new();
        stats.apply(&Report { at_ms: 1_000, untracked_bytes: 10, ..Default::default() });
        stats.apply(&Report { at_ms: 2_000, untracked_bytes: 5, ..Default::default() });
        assert_eq!(stats.untracked(), 15);
    }

    #[test]
    fn ancestors_decide_the_program() {
        let scope = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.konsole-1.scope";
        let mut stats = Stats::new();
        let konsole = ProcessInfo { pid: 1, cgroup: scope.into(), exe: "/usr/bin/konsole".into(), ..Default::default() };
        let zsh = ProcessInfo { pid: 2, ppid: 1, cgroup: scope.into(), exe: "/usr/bin/zsh".into(), ..Default::default() };
        let curl = ProcessInfo { pid: 3, ppid: 2, cgroup: scope.into(), exe: "/usr/bin/curl".into(), ..Default::default() };
        stats.apply(&report(1_000, vec![konsole, zsh, curl], vec![flow(1, 3, "1.2.3.4:443", 1, 1)]));
        assert_eq!(view(&stats.programs(), "curl").id.key, "exe:/usr/bin/curl");
    }
}
