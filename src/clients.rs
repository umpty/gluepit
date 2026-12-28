use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use lru::LruCache;

pub const BAIT_WINDOW: Duration = Duration::from_secs(3600);
pub const MEMORY: Duration = Duration::from_hours(24);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub requests: u32,
    pub bytes: u64,
    pub time: Duration,
    pub connections: u32,
    pub trap_connections: usize,
    pub table: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            requests: 500,
            bytes: 2 * 1024 * 1024,
            time: Duration::from_mins(15),
            connections: 2,
            trap_connections: 64,
            table: 50_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientId(IpAddr);

impl ClientId {
    pub fn address(self) -> IpAddr {
        self.0
    }
}

impl ClientId {
    pub fn new(address: IpAddr) -> Self {
        match address.to_canonical() {
            IpAddr::V6(v6) => {
                let mut octets = v6.octets();
                octets[8..].fill(0);
                Self(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            other @ IpAddr::V4(_) => Self(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Requests,
    Bytes,
    Time,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    pub why: Why,
    pub requests: u32,
    pub bytes: u64,
    pub seconds: u64,
}

pub enum Enter {
    Stranger,
    Caught { guard: Guard, first: bool },
    Spent(Option<Ended>),
    Busy(bool),
}

#[derive(Debug, Clone, Copy)]
enum Stage {
    Baited,
    Caught,
}

#[derive(Debug)]
struct Entry {
    stage: Stage,
    since: Instant,
    caught_at: Instant,
    requests: u32,
    bytes: u64,
    connections: u32,
    end_reported: bool,
}

pub struct Clients {
    limits: Limits,
    table: Mutex<LruCache<ClientId, Entry>>,
    trapped: AtomicUsize,
}

impl Clients {
    pub fn new(limits: Limits) -> Arc<Self> {
        let size = NonZeroUsize::new(limits.table.max(1)).unwrap_or(NonZeroUsize::MIN);
        Arc::new(Self {
            limits,
            table: Mutex::new(LruCache::new(size)),
            trapped: AtomicUsize::new(0),
        })
    }

    fn lock(&self) -> MutexGuard<'_, LruCache<ClientId, Entry>> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn trapped_connections(&self) -> usize {
        self.trapped.load(Ordering::Relaxed)
    }

    pub fn baited_only(&self) -> Vec<ClientId> {
        self.lock()
            .iter()
            .filter(|(_, entry)| matches!(entry.stage, Stage::Baited))
            .map(|(id, _)| *id)
            .collect()
    }

    pub fn known(&self) -> usize {
        self.lock().len()
    }

    pub fn bait(&self, id: ClientId, now: Instant) -> bool {
        let mut table = self.lock();
        if let Some(entry) = table.get_mut(&id)
            && now.saturating_duration_since(entry.since) < MEMORY
        {
            if matches!(entry.stage, Stage::Baited) {
                entry.since = now;
            }
            return false;
        }
        table.put(
            id,
            Entry {
                stage: Stage::Baited,
                since: now,
                caught_at: now,
                requests: 0,
                bytes: 0,
                connections: 0,
                end_reported: false,
            },
        );
        true
    }

    pub fn enter(self: &Arc<Self>, id: ClientId, now: Instant) -> Enter {
        let mut table = self.lock();
        let Some(entry) = table.get_mut(&id) else {
            return Enter::Stranger;
        };
        let age = now.saturating_duration_since(entry.since);
        let first = match entry.stage {
            Stage::Baited if age >= BAIT_WINDOW => {
                table.pop(&id);
                return Enter::Stranger;
            }
            Stage::Caught if age >= MEMORY => {
                table.pop(&id);
                return Enter::Stranger;
            }
            Stage::Baited => true,
            Stage::Caught => false,
        };
        if first {
            entry.stage = Stage::Caught;
            entry.caught_at = now;
        }
        let spent = if entry.requests >= self.limits.requests {
            Some(Why::Requests)
        } else if entry.bytes >= self.limits.bytes {
            Some(Why::Bytes)
        } else if now.saturating_duration_since(entry.caught_at) >= self.limits.time {
            Some(Why::Time)
        } else {
            None
        };
        if let Some(why) = spent {
            let report = (!entry.end_reported).then_some(Ended {
                why,
                requests: entry.requests,
                bytes: entry.bytes,
                seconds: now.saturating_duration_since(entry.caught_at).as_secs(),
            });
            entry.end_reported = true;
            return Enter::Spent(report);
        }
        if entry.connections >= self.limits.connections {
            return Enter::Busy(first);
        }
        if self
            .trapped
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < self.limits.trap_connections).then_some(count + 1)
            })
            .is_err()
        {
            return Enter::Busy(first);
        }
        entry.connections += 1;
        entry.requests += 1;
        Enter::Caught {
            guard: Guard {
                clients: Arc::clone(self),
                id,
            },
            first,
        }
    }
}

pub struct Guard {
    clients: Arc<Clients>,
    id: ClientId,
}

impl Guard {
    pub fn allow(&self, bytes: usize) -> bool {
        let mut table = self.clients.lock();
        let Some(entry) = table.peek_mut(&self.id) else {
            return false;
        };
        let size = bytes as u64;
        if entry.bytes.saturating_add(size) > self.clients.limits.bytes {
            entry.bytes = self.clients.limits.bytes;
            return false;
        }
        entry.bytes += size;
        true
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.clients.trapped.fetch_sub(1, Ordering::AcqRel);
        if let Some(entry) = self.clients.lock().peek_mut(&self.id) {
            entry.connections = entry.connections.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(last: u8) -> ClientId {
        ClientId::new(IpAddr::from([192, 0, 2, last]))
    }

    fn small() -> Limits {
        Limits {
            requests: 3,
            bytes: 100,
            time: Duration::from_secs(60),
            connections: 2,
            trap_connections: 3,
            table: 4,
        }
    }

    #[test]
    fn a_stranger_who_never_took_the_bait_is_not_let_in() {
        let clients = Clients::new(small());
        assert!(matches!(
            clients.enter(id(1), Instant::now()),
            Enter::Stranger
        ));
        assert_eq!(clients.known(), 0);
    }

    #[test]
    fn the_first_entry_after_the_bait_catches_and_later_ones_do_not() {
        let clients = Clients::new(small());
        let now = Instant::now();
        assert!(clients.bait(id(1), now));
        assert!(!clients.bait(id(1), now));
        let Enter::Caught { guard, first } = clients.enter(id(1), now) else {
            panic!("not caught");
        };
        assert!(first);
        drop(guard);
        let Enter::Caught { first, .. } = clients.enter(id(1), now) else {
            panic!("not caught");
        };
        assert!(!first);
    }

    #[test]
    fn asking_for_the_bait_again_keeps_it_fresh() {
        let clients = Clients::new(small());
        let now = Instant::now();
        clients.bait(id(1), now);
        let later = now + BAIT_WINDOW - Duration::from_secs(60);
        assert!(!clients.bait(id(1), later));
        let note = later + Duration::from_secs(120);
        assert!(matches!(clients.enter(id(1), note), Enter::Caught { .. }));
    }

    #[test]
    fn the_bait_is_forgotten_after_an_hour() {
        let clients = Clients::new(small());
        let now = Instant::now();
        clients.bait(id(1), now);
        assert!(matches!(
            clients.enter(id(1), now + BAIT_WINDOW),
            Enter::Stranger
        ));
    }

    #[test]
    fn a_caught_client_is_forgotten_after_a_day_and_can_be_caught_again() {
        let clients = Clients::new(small());
        let now = Instant::now();
        clients.bait(id(1), now);
        drop(clients.enter(id(1), now));
        assert!(matches!(
            clients.enter(id(1), now + MEMORY),
            Enter::Stranger
        ));
        assert!(clients.bait(id(1), now + MEMORY));
    }

    #[test]
    fn requests_are_limited_and_the_end_is_reported_once() {
        let clients = Clients::new(small());
        let now = Instant::now();
        clients.bait(id(1), now);
        for _ in 0..3 {
            assert!(matches!(clients.enter(id(1), now), Enter::Caught { .. }));
        }
        let Enter::Spent(Some(ended)) = clients.enter(id(1), now) else {
            panic!("not spent");
        };
        assert_eq!((ended.why, ended.requests), (Why::Requests, 3));
        assert!(matches!(clients.enter(id(1), now), Enter::Spent(None)));
    }

    #[test]
    fn bytes_are_limited() {
        let clients = Clients::new(small());
        let now = Instant::now();
        clients.bait(id(1), now);
        let Enter::Caught { guard, .. } = clients.enter(id(1), now) else {
            panic!("not caught");
        };
        assert!(guard.allow(60));
        assert!(!guard.allow(60));
        assert!(!guard.allow(1));
        drop(guard);
        let Enter::Spent(Some(ended)) = clients.enter(id(1), now) else {
            panic!("not spent");
        };
        assert_eq!(ended.why, Why::Bytes);
    }

    #[test]
    fn time_is_limited() {
        let clients = Clients::new(small());
        let now = Instant::now();
        clients.bait(id(1), now);
        drop(clients.enter(id(1), now));
        let later = now + Duration::from_secs(61);
        let Enter::Spent(Some(ended)) = clients.enter(id(1), later) else {
            panic!("not spent");
        };
        assert_eq!((ended.why, ended.seconds), (Why::Time, 61));
    }

    #[test]
    fn connections_are_limited_per_client_and_in_all() {
        let clients = Clients::new(small());
        let now = Instant::now();
        for last in 1..=3 {
            clients.bait(id(last), now);
        }
        let first = clients.enter(id(1), now);
        let second = clients.enter(id(1), now);
        assert!(matches!(
            (&first, &second),
            (Enter::Caught { .. }, Enter::Caught { .. })
        ));
        assert!(matches!(clients.enter(id(1), now), Enter::Busy(_)));
        let third = clients.enter(id(2), now);
        assert!(matches!(third, Enter::Caught { .. }));
        assert_eq!(clients.trapped_connections(), 3);
        assert!(matches!(clients.enter(id(3), now), Enter::Busy(_)));
        drop(first);
        assert!(matches!(clients.enter(id(3), now), Enter::Caught { .. }));
    }

    #[test]
    fn the_table_never_grows_past_its_size() {
        let clients = Clients::new(small());
        let now = Instant::now();
        for last in 0..50 {
            clients.bait(id(last), now);
        }
        assert_eq!(clients.known(), 4);
    }

    #[test]
    fn addresses_of_one_ipv6_network_share_a_client() {
        let one = ClientId::new("2001:db8:1:2:aaaa::1".parse().unwrap());
        let two = ClientId::new("2001:db8:1:2:bbbb::9".parse().unwrap());
        let other = ClientId::new("2001:db8:1:3::1".parse().unwrap());
        assert_eq!(one, two);
        assert_ne!(one, other);
        let mapped = ClientId::new("::ffff:192.0.2.5".parse().unwrap());
        assert_eq!(mapped, id(5));
    }

    #[test]
    fn a_guard_for_a_forgotten_client_gives_nothing() {
        let clients = Clients::new(small());
        let now = Instant::now();
        clients.bait(id(1), now);
        let Enter::Caught { guard, .. } = clients.enter(id(1), now) else {
            panic!("not caught");
        };
        for last in 10..20 {
            clients.bait(id(last), now);
        }
        assert!(!guard.allow(1));
        drop(guard);
        assert_eq!(clients.trapped_connections(), 0);
    }
}
