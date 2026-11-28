//! Pure, generation-keyed process grouping for the connections view.

use super::connections::Filter;
use q2route_core::{decide::Route, ipc::ConnInfo};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupKey {
    pub app: String,
    pub pid: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AppGroup {
    pub key: GroupKey,
    pub exe: String,
    pub exe_path: String,
    pub children: Vec<usize>,
    pub active: usize,
    pub total: usize,
    pub up: Option<u64>,
    pub down: Option<u64>,
    pub route: Option<Route>,
    pub newest_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisibleRow {
    Parent(usize),
    Child(usize),
}

/// Cached indices into the caller's connection slice. Keep that slice unchanged
/// until its generation changes; returned indices are valid for that generation.
#[derive(Default)]
pub struct GroupCache {
    pub groups: Vec<AppGroup>,
    pub rows: Vec<VisibleRow>,
    /// Matching connection indices in original source order (for the flat view).
    pub filtered: Vec<usize>,
    generation: Option<u64>,
    filter: Option<Filter>,
    expanded: HashSet<GroupKey>,
}

impl GroupCache {
    /// Returns whether groups or visible rows changed/rebuilt. A generation is
    /// the caller's promise of data equality; cache hits never inspect `conns`.
    /// Expansion-only updates rebuild rows, not groups or filtered indices.
    pub fn update(
        &mut self,
        conns: &[ConnInfo],
        generation: u64,
        filter: &Filter,
        expanded: &HashSet<GroupKey>,
    ) -> bool {
        let regroup = self.generation != Some(generation) || self.filter.as_ref() != Some(filter);
        if !regroup && self.expanded == *expanded {
            return false;
        }
        if regroup {
            self.groups.clear();
            self.filtered.clear();
            let matches = super::connections::filter(conns, filter);
            let mut matches = matches.into_iter().peekable();
            let mut by_key = HashMap::<GroupKey, usize>::new();
            for (index, c) in conns.iter().enumerate() {
                if !matches.peek().is_some_and(|next| std::ptr::eq(*next, c)) {
                    continue;
                }
                matches.next();
                self.filtered.push(index);
                let key = GroupKey {
                    app: if c.exe_path.is_empty() {
                        &c.exe
                    } else {
                        &c.exe_path
                    }
                    .clone(),
                    pid: c.pid,
                };
                let group_index = *by_key.entry(key.clone()).or_insert_with(|| {
                    self.groups.push(AppGroup {
                        key,
                        exe: c.exe.clone(),
                        exe_path: c.exe_path.clone(),
                        children: Vec::new(),
                        active: 0,
                        total: 0,
                        up: None,
                        down: None,
                        route: Some(c.route.clone()),
                        newest_ms: 0,
                    });
                    self.groups.len() - 1
                });
                let g = &mut self.groups[group_index];
                g.children.push(index);
                g.total = g.total.saturating_add(1);
                g.active = g.active.saturating_add(usize::from(c.ended_ms.is_none()));
                if let Some(n) = c.up {
                    g.up = Some(g.up.unwrap_or(0).saturating_add(n));
                }
                if let Some(n) = c.down {
                    g.down = Some(g.down.unwrap_or(0).saturating_add(n));
                }
                if g.route.as_ref() != Some(&c.route) {
                    g.route = None;
                }
                g.newest_ms = g.newest_ms.max(c.started_ms);
            }
            // Cache the lowercase sort key once per group, not per comparison.
            self.groups.sort_by_cached_key(|g| {
                (
                    std::cmp::Reverse(g.active),
                    std::cmp::Reverse(g.up.unwrap_or(0).saturating_add(g.down.unwrap_or(0))),
                    g.exe.to_lowercase(),
                    g.key.clone(),
                )
            });
            self.generation = Some(generation);
            self.filter = Some(filter.clone());
        }
        self.expanded.clone_from(expanded);
        self.rows.clear();
        for (index, group) in self.groups.iter().enumerate() {
            self.rows.push(VisibleRow::Parent(index));
            if expanded.contains(&group.key) {
                self.rows
                    .extend(group.children.iter().copied().map(VisibleRow::Child));
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use q2route_core::config::Protocol;

    fn conn(exe: &str, path: &str, pid: u32) -> ConnInfo {
        ConnInfo {
            id: 1,
            proto: Protocol::Tcp,
            pid,
            exe: exe.into(),
            exe_path: path.into(),
            local: "127.0.0.1:1000".parse().unwrap(),
            dst: "192.0.2.1:443".parse().unwrap(),
            domain: None,
            route: Route::Direct,
            group_id: None,
            reason: String::new(),
            started_ms: 10,
            ended_ms: None,
            up: None,
            down: None,
        }
    }
    fn all() -> Filter {
        Filter {
            text: String::new(),
            active_only: false,
        }
    }
    fn build(conns: &[ConnInfo]) -> GroupCache {
        let mut cache = GroupCache::default();
        assert!(cache.update(conns, 1, &all(), &HashSet::new()));
        cache
    }

    #[test]
    fn keys_use_path_or_name_and_pid() {
        let cache = build(&[
            conn("a.exe", "C:/a.exe", 1),
            conn("a.exe", "C:/a.exe", 1),
            conn("a.exe", "D:/a.exe", 1),
            conn("a.exe", "C:/a.exe", 2),
            conn("a.exe", "", 1),
            conn("b.exe", "", 1),
        ]);
        assert_eq!(cache.groups.len(), 5);
        let g = cache
            .groups
            .iter()
            .find(|g| g.key.app == "C:/a.exe" && g.key.pid == 1)
            .unwrap();
        assert_eq!(g.children, [0, 1]);
        assert_eq!(g.exe_path, "C:/a.exe");
        assert!(cache.groups.iter().any(|g| g.key.app == "a.exe"));
    }

    #[test]
    fn counts_unknown_bytes_newest_and_common_route() {
        let mut a = conn("a", "", 1);
        a.up = Some(7);
        a.started_ms = 20;
        let mut b = a.clone();
        b.up = None;
        b.down = Some(5);
        b.ended_ms = Some(40);
        let cache = build(&[a, b]);
        let g = &cache.groups[0];
        assert_eq!(
            (g.active, g.total, g.up, g.down, g.newest_ms),
            (1, 2, Some(7), Some(5), 20)
        );
        assert_eq!(g.route, Some(Route::Direct));
        let unknown = build(&[conn("b", "", 2)]);
        assert_eq!((unknown.groups[0].up, unknown.groups[0].down), (None, None));
    }

    #[test]
    fn sums_saturate_and_different_proxy_routes_are_mixed() {
        let mut a = conn("a", "", 1);
        a.up = Some(u64::MAX);
        a.down = Some(u64::MAX);
        a.route = Route::Proxy("one".into());
        let mut b = a.clone();
        b.up = Some(1);
        b.route = Route::Proxy("two".into());
        let cache = build(&[a, b]);
        assert_eq!(
            (cache.groups[0].up, cache.groups[0].down),
            (Some(u64::MAX), Some(u64::MAX))
        );
        assert_eq!(cache.groups[0].route, None);
    }

    #[test]
    fn sort_active_then_total_bytes_then_case_insensitive_name_then_key() {
        let mut ended = conn("ended", "", 1);
        ended.ended_ms = Some(1);
        ended.up = Some(u64::MAX);
        let mut big = conn("z", "", 1);
        big.down = Some(10);
        let conns = [
            ended,
            conn("beta", "", 1),
            conn("Alpha", "z", 2),
            conn("alpha", "a", 3),
            conn("alpha", "a", 1),
            big,
            conn("many", "", 1),
            conn("many", "", 1),
        ];
        let cache = build(&conns);
        let keys: Vec<_> = cache
            .groups
            .iter()
            .map(|g| (g.exe.as_str(), g.key.pid))
            .collect();
        assert_eq!(
            keys,
            [
                ("many", 1),
                ("z", 1),
                ("alpha", 1),
                ("alpha", 3),
                ("Alpha", 2),
                ("beta", 1),
                ("ended", 1)
            ]
        );
    }

    #[test]
    fn filters_before_grouping_and_preserves_original_indices() {
        let mut a = conn("browser.exe", "", 1);
        a.domain = Some("Docs.Example".into());
        let mut b = a.clone();
        b.domain = Some("other.example".into());
        b.ended_ms = Some(50);
        let conns = [conn("other", "", 2), a, b];
        let mut cache = GroupCache::default();
        let expanded = HashSet::new();
        let mut f = Filter {
            text: " DOCS.EXAMPLE ".into(),
            active_only: false,
        };
        assert!(cache.update(&conns, 1, &f, &expanded));
        assert_eq!(cache.filtered, [1]);
        assert_eq!(cache.groups[0].children, [1]);
        f.text = "BROWSER".into();
        assert!(cache.update(&conns, 1, &f, &expanded));
        assert_eq!(cache.filtered, [1, 2]);
        assert_eq!(cache.groups[0].total, 2);
        f.active_only = true;
        assert!(cache.update(&conns, 1, &f, &expanded));
        assert_eq!(cache.filtered, [1]);
        assert_eq!(cache.groups[0].total, 1);
        f.text = "missing".into();
        cache.update(&conns, 1, &f, &expanded);
        assert!(cache.groups.is_empty());
        assert!(cache.rows.is_empty());
    }

    #[test]
    fn expanded_keys_survive_filter_and_data_refresh_with_ordered_flat_rows() {
        let conns = [conn("b", "", 2), conn("a", "", 1), conn("b", "", 2)];
        let expanded = HashSet::from([GroupKey {
            app: "b".into(),
            pid: 2,
        }]);
        let saved = expanded.clone();
        let mut cache = GroupCache::default();
        cache.update(&conns, 1, &all(), &expanded);
        assert_eq!(
            cache.rows,
            [
                VisibleRow::Parent(0),
                VisibleRow::Child(0),
                VisibleRow::Child(2),
                VisibleRow::Parent(1)
            ]
        );
        let hidden = Filter {
            text: "no match".into(),
            active_only: false,
        };
        cache.update(&conns, 1, &hidden, &expanded);
        assert!(cache.rows.is_empty());
        cache.update(&conns, 2, &all(), &expanded);
        assert_eq!(expanded, saved);
        assert_eq!(
            cache.rows,
            [
                VisibleRow::Parent(0),
                VisibleRow::Child(0),
                VisibleRow::Child(2),
                VisibleRow::Parent(1)
            ]
        );
        cache.update(&conns, 2, &all(), &HashSet::new());
        assert_eq!(cache.rows, [VisibleRow::Parent(0), VisibleRow::Parent(1)]);
    }

    #[test]
    fn generation_controls_rebuild_and_unchanged_inputs_reuse_cache() {
        let conns = [conn("a", "", 1)];
        let mut cache = GroupCache::default();
        let mut expanded = HashSet::new();
        assert!(cache.update(&conns, 0, &all(), &expanded));
        let groups_ptr = cache.groups.as_ptr();
        let rows_ptr = cache.rows.as_ptr();
        assert!(!cache.update(&conns, 0, &all(), &expanded));
        assert_eq!(cache.groups.as_ptr(), groups_ptr);
        assert_eq!(cache.rows.as_ptr(), rows_ptr);
        // Same generation is an explicit promise: data is not inspected on cache hits.
        assert!(!cache.update(&[], 0, &all(), &expanded));
        assert_eq!(cache.filtered, [0]);
        expanded.insert(cache.groups[0].key.clone());
        assert!(cache.update(&conns, 0, &all(), &expanded));
        assert_eq!(cache.groups.as_ptr(), groups_ptr);
        assert_eq!(cache.rows, [VisibleRow::Parent(0), VisibleRow::Child(0)]);
        assert!(cache.update(&[], 1, &all(), &expanded));
        assert!(cache.groups.is_empty());
        assert!(cache.filtered.is_empty());
    }
}
