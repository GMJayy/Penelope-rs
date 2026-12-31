//! Command registry and command metadata (extension seam for new commands).

use crate::core::App;
use crate::menu::lineedit::Completion;

/// Handler signature for a menu command. Returns true to stop the menu.
pub type Handler = fn(&mut App, &str) -> bool;

/// Completion callback receiving the full line up to the cursor.
pub type Completer = fn(&App, &str) -> Completion;

/// Declarative description of one command.
#[derive(Clone)]
pub struct CommandSpec {
    /// Primary command name.
    pub name: &'static str,
    /// Short alias (may be empty).
    pub short: &'static str,
    /// Group shown by `help`.
    pub group: &'static str,
    /// One-line summary.
    pub summary: &'static str,
    /// Usage and examples text for `help <command>`.
    pub usage: &'static str,
    /// Handler function.
    pub handler: Handler,
    /// Optional TAB completion function.
    pub completer: Option<Completer>,
    /// Additional accepted aliases.
    pub aliases: &'static [&'static str],
}

/// Registry holding all menu commands.
pub struct CommandRegistry {
    specs: Vec<CommandSpec>,
}

impl CommandRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        CommandRegistry { specs: Vec::new() }
    }

    /// Register a command.
    pub fn register(&mut self, spec: CommandSpec) {
        self.specs.push(spec);
    }

    /// All commands.
    pub fn all(&self) -> &[CommandSpec] {
        &self.specs
    }

    /// Find a command by exact primary name.
    pub fn find(&self, name: &str) -> Option<&CommandSpec> {
        self.specs.iter().find(|s| s.name == name)
    }

    /// Primary names in registration order.
    pub fn names(&self) -> Vec<&'static str> {
        self.specs.iter().map(|s| s.name).collect()
    }

    /// Resolve a user token via exact name, alias, or unique prefix.
    pub fn resolve(&self, token: &str) -> Resolution {
        if token.is_empty() {
            return Resolution::NotFound;
        }
        if let Some(spec) = self.specs.iter().find(|s| s.name == token) {
            return Resolution::Found(spec.name);
        }
        for spec in &self.specs {
            if spec.short == token || spec.aliases.contains(&token) {
                return Resolution::Found(spec.name);
            }
        }
        let matches: Vec<&'static str> = self
            .specs
            .iter()
            .filter(|s| s.name.starts_with(token))
            .map(|s| s.name)
            .collect();
        match matches.len() {
            0 => Resolution::NotFound,
            1 => Resolution::Found(matches[0]),
            _ => Resolution::Ambiguous(matches),
        }
    }

    /// Commands grouped by group name for `help`.
    pub fn grouped(&self) -> Vec<(&'static str, Vec<&CommandSpec>)> {
        let mut groups: Vec<(&'static str, Vec<&CommandSpec>)> = Vec::new();
        for spec in &self.specs {
            if let Some(group) = groups.iter_mut().find(|(g, _)| *g == spec.group) {
                group.1.push(spec);
            } else {
                groups.push((spec.group, vec![spec]));
            }
        }
        groups
    }
}

impl Default for CommandRegistry {
    fn default() -> Self {
        CommandRegistry::new()
    }
}

/// Result of resolving a command token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Resolved to a primary command name.
    Found(&'static str),
    /// Unknown command.
    NotFound,
    /// Prefix matches multiple commands.
    Ambiguous(Vec<&'static str>),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy(_app: &mut App, _args: &str) -> bool {
        false
    }

    fn registry() -> CommandRegistry {
        let mut registry = CommandRegistry::new();
        registry.register(CommandSpec {
            name: "interact",
            short: "i",
            group: "Session Management",
            summary: "Interact",
            usage: "interact [SessionID]",
            handler: dummy,
            completer: None,
            aliases: &[],
        });
        registry.register(CommandSpec {
            name: "interfaces",
            short: "",
            group: "Shell Management",
            summary: "Interfaces",
            usage: "interfaces",
            handler: dummy,
            completer: None,
            aliases: &[],
        });
        registry.register(CommandSpec {
            name: "exit",
            short: "q",
            group: "Miscellaneous",
            summary: "Exit",
            usage: "exit",
            handler: dummy,
            completer: None,
            aliases: &["quit"],
        });
        registry
    }

    #[test]
    fn resolves_exact_names_aliases_and_prefixes() {
        let reg = registry();
        assert_eq!(reg.resolve("interact"), Resolution::Found("interact"));
        assert_eq!(reg.resolve("i"), Resolution::Found("interact"));
        assert_eq!(reg.resolve("q"), Resolution::Found("exit"));
        assert_eq!(reg.resolve("quit"), Resolution::Found("exit"));
        assert_eq!(reg.resolve("use"), Resolution::NotFound);
    }

    #[test]
    fn ambiguous_prefix_is_reported() {
        let reg = registry();
        match reg.resolve("inter") {
            Resolution::Ambiguous(matches) => {
                assert!(matches.contains(&"interact"));
                assert!(matches.contains(&"interfaces"));
            }
            other => panic!("unexpected resolution: {:?}", other),
        }
    }
}
