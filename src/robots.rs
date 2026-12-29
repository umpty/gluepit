#[derive(Debug, Default)]
pub struct Robots {
    groups: Vec<Group>,
}

#[derive(Debug, Default)]
struct Group {
    agents: Vec<String>,
    rules: Vec<(bool, String)>,
}

impl Robots {
    pub fn parse(text: &str) -> Self {
        let mut groups: Vec<Group> = Vec::new();
        let mut collecting_agents = false;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
            match name.as_str() {
                "user-agent" => {
                    if !collecting_agents || groups.is_empty() {
                        groups.push(Group::default());
                    }
                    collecting_agents = true;
                    if let Some(group) = groups.last_mut() {
                        group.agents.push(value.to_ascii_lowercase());
                    }
                }
                "allow" | "disallow" => {
                    collecting_agents = false;
                    if let Some(group) = groups.last_mut() {
                        group.rules.push((name == "allow", value.to_owned()));
                    }
                }
                _ => {}
            }
        }
        Self { groups }
    }

    pub fn agents(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for name in self.groups.iter().flat_map(|group| group.agents.iter()) {
            if name != "*" && !name.is_empty() && !names.contains(name) {
                names.push(name.clone());
            }
        }
        names
    }

    pub fn allows(&self, agent: &str, path: &str) -> bool {
        let agent = agent.to_ascii_lowercase();
        let best = self
            .groups
            .iter()
            .flat_map(|group| group.agents.iter().map(move |name| (name, group)))
            .filter(|(name, _)| name.as_str() != "*" && agent.contains(name.as_str()))
            .map(|(name, _)| name.len())
            .max();
        let rules = self.groups.iter().filter(|group| {
            group.agents.iter().any(|name| match best {
                Some(length) => name.len() == length && agent.contains(name.as_str()),
                None => name == "*",
            })
        });
        let mut verdict: Option<(usize, bool)> = None;
        for (allow, pattern) in rules.flat_map(|group| group.rules.iter()) {
            if pattern.is_empty() || !matches(pattern, path) {
                continue;
            }
            let weight = pattern.len();
            let better = match verdict {
                None => true,
                Some((best, was_allow)) => {
                    weight > best || (weight == best && *allow && !was_allow)
                }
            };
            if better {
                verdict = Some((weight, *allow));
            }
        }
        verdict.is_none_or(|(_, allow)| allow)
    }
}

fn matches(pattern: &str, path: &str) -> bool {
    let (pattern, anchored) = pattern
        .strip_suffix('$')
        .map_or((pattern, false), |rest| (rest, true));
    let pieces: Vec<&str> = pattern.split('*').collect();
    let mut position = 0;
    for (index, piece) in pieces.iter().enumerate() {
        if index == 0 {
            if !path.starts_with(piece) {
                return false;
            }
            position = piece.len();
        } else if let Some(found) = path[position..].find(piece) {
            position += found + piece.len();
        } else {
            return false;
        }
    }
    !anchored
        || position == path.len()
        || pieces
            .last()
            .is_some_and(|last| last.is_empty() && pieces.len() > 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lines_gluepit_writes_forbid_the_bait_for_every_crawler() {
        let robots = Robots::parse("User-agent: *\nDisallow: /backup-archive/\n");
        for agent in ["Googlebot", "bingbot", "DuckDuckBot", "anything"] {
            assert!(!robots.allows(agent, "/backup-archive/"), "{agent}");
            assert!(!robots.allows(agent, "/backup-archive/x/y"), "{agent}");
            assert!(robots.allows(agent, "/"), "{agent}");
            assert!(robots.allows(agent, "/backup-archive-2/"), "{agent}");
        }
    }

    #[test]
    fn a_group_for_a_named_crawler_replaces_the_group_for_everybody() {
        let robots = Robots::parse(
            "User-agent: *\nDisallow: /backup-archive/\n\nUser-agent: Googlebot\nDisallow: /private/\n",
        );
        assert!(!robots.allows("Mozilla/5.0 (compatible; Googlebot/2.1)", "/private/a"));
        assert!(robots.allows("Googlebot", "/backup-archive/"));
        assert!(!robots.allows("bingbot", "/backup-archive/"));
    }

    #[test]
    fn the_longest_rule_wins_and_allow_wins_a_tie() {
        let robots = Robots::parse(
            "User-agent: *\nDisallow: /backup-archive/\nAllow: /backup-archive/public/\nDisallow: /x\nAllow: /x\n",
        );
        assert!(robots.allows("a", "/backup-archive/public/f"));
        assert!(!robots.allows("a", "/backup-archive/secret"));
        assert!(robots.allows("a", "/x"));
    }

    #[test]
    fn wildcards_anchors_comments_and_empty_rules() {
        let robots = Robots::parse(
            "User-agent: a\nUser-agent: b\nDisallow: /*.zip$ # no zips\nDisallow: /tmp*/cache\nDisallow:\n",
        );
        for agent in ["a", "b"] {
            assert!(!robots.allows(agent, "/dir/file.zip"));
            assert!(robots.allows(agent, "/dir/file.zip.txt"));
            assert!(!robots.allows(agent, "/tmp123/cache"));
            assert!(robots.allows(agent, "/other"));
        }
        assert!(Robots::parse("").allows("a", "/anything"));
        assert!(Robots::parse("nonsense\nDisallow: /x").allows("a", "/x"));
    }
}
