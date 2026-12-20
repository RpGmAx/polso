//! Reverse lookups, once per address, in the background: a guess, shown as such.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};

const WORKERS: usize = 2;

pub struct Reverse {
    asked: HashSet<IpAddr>,
    requests: Sender<IpAddr>,
    answers: Receiver<(IpAddr, String)>,
}

impl Default for Reverse {
    fn default() -> Self {
        Self::new()
    }
}

impl Reverse {
    pub fn new() -> Self {
        let (requests, queue) = channel::<IpAddr>();
        let (reply, answers) = channel();
        let queue = Arc::new(Mutex::new(queue));
        for _ in 0..WORKERS {
            let (queue, reply) = (Arc::clone(&queue), reply.clone());
            std::thread::spawn(move || {
                loop {
                    let Ok(addr) = queue.lock().unwrap().recv() else { return };
                    if let Ok(name) = dns_lookup::lookup_addr(&addr) {
                        // Without a name, the resolver echoes the address back.
                        if name != addr.to_string() && reply.send((addr, name)).is_err() {
                            return;
                        }
                    }
                }
            });
        }
        Self { asked: HashSet::new(), requests, answers }
    }

    pub fn request(&mut self, addr: IpAddr) {
        if !addr.is_loopback() && !addr.is_unspecified() && self.asked.insert(addr) {
            let _ = self.requests.send(addr);
        }
    }

    pub fn answers(&self) -> Vec<(IpAddr, String)> {
        self.answers.try_iter().collect()
    }
}
