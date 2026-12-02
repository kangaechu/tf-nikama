//! Interpretation of `terraform show -json` plans and apply output.

use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanSummary {
    pub create: u32,
    pub update: u32,
    pub delete: u32,
    pub replace: u32,
    /// Resources brought under management by `import` blocks. An import may
    /// also carry an update, which is counted in `update` as well.
    pub import: u32,
    /// Resources removed from state without destroying the remote object.
    pub forget: u32,
    pub output_changes: u32,
    /// Per-resource rows: (address, action label).
    pub rows: Vec<(String, String)>,
    pub drift: Vec<ResourceDrift>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceDrift {
    address: String,
    action: &'static str,
    attributes: Vec<String>,
}

impl PlanSummary {
    /// Whether there are any planned actions. Observed drift is informational.
    pub fn is_empty(&self) -> bool {
        self.create == 0
            && self.update == 0
            && self.delete == 0
            && self.replace == 0
            && self.import == 0
            && self.forget == 0
            && self.output_changes == 0
    }
    pub fn short(&self) -> String {
        let mut s = format!(
            "+{} ~{} -{} ±{}",
            self.create, self.update, self.delete, self.replace
        );
        if self.import > 0 {
            s.push_str(&format!(" ↓{}", self.import));
        }
        if self.forget > 0 {
            s.push_str(&format!(" forget {}", self.forget));
        }
        if !self.drift.is_empty() {
            s.push_str(&format!(" drift {}", self.drift.len()));
        }
        s
    }

    pub fn drift_output(&self) -> String {
        let mut out = String::new();
        for drift in &self.drift {
            let address = drift.address.replace(['\r', '\n'], " ");
            out.push_str(&format!("{}: {}\n", address, drift.action));
            for attribute in &drift.attributes {
                out.push_str(&format!("  {}\n", attribute));
            }
        }
        out
    }
}

/// `(imported, added, changed, destroyed)` parsed from apply or destroy output.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApplySummary {
    pub imported: u32,
    pub added: u32,
    pub changed: u32,
    pub destroyed: u32,
}

#[derive(Debug, Deserialize)]
struct TfPlan {
    #[serde(default)]
    resource_changes: Vec<ResourceChange>,
    #[serde(default)]
    resource_drift: Vec<DriftChange>,
    #[serde(default)]
    output_changes: BTreeMap<String, Change>,
}

#[derive(Debug, Deserialize)]
struct ResourceChange {
    address: String,
    change: Change,
}

#[derive(Debug, Deserialize)]
struct Change {
    #[serde(default)]
    actions: Vec<String>,
    /// Present when the resource is being imported (`import` block).
    #[serde(default)]
    importing: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct DriftChange {
    address: String,
    change: DriftValues,
}

#[derive(Debug, Deserialize)]
struct DriftValues {
    #[serde(default)]
    actions: Vec<String>,
    #[serde(default)]
    before: Value,
    #[serde(default)]
    after: Value,
    before_sensitive: Option<Value>,
    after_sensitive: Option<Value>,
}

fn classify(actions: &[String]) -> Option<&'static str> {
    let a: Vec<&str> = actions.iter().map(|s| s.as_str()).collect();
    match a.as_slice() {
        [] | ["no-op"] => None,
        ["read"] => None,
        ["create"] => Some("create"),
        ["update"] => Some("update"),
        ["delete"] => Some("delete"),
        ["delete", "create"] | ["create", "delete"] => Some("replace"),
        ["forget"] => Some("forget"),
        ["forget", "create"] | ["create", "forget"] => Some("forget+create"),
        _ => Some("update"),
    }
}

/// Parse a plan JSON document into a summary.
pub fn plan_summary_from_json(json: &str) -> Result<PlanSummary, serde_json::Error> {
    let plan: TfPlan = serde_json::from_str(json)?;
    let mut s = PlanSummary::default();
    for rc in &plan.resource_changes {
        let kind = classify(&rc.change.actions);
        if let Some(kind) = kind {
            match kind {
                "create" => s.create += 1,
                "update" => s.update += 1,
                "delete" => s.delete += 1,
                "replace" => s.replace += 1,
                "forget" => s.forget += 1,
                "forget+create" => {
                    s.forget += 1;
                    s.create += 1;
                }
                _ => {}
            }
        }
        let importing = rc.change.importing.is_some();
        if importing {
            s.import += 1;
        }
        let label = match (importing, kind) {
            (true, None) => "import".to_string(),
            (true, Some(k)) => format!("import+{}", k),
            (false, Some(k)) => k.to_string(),
            (false, None) => continue,
        };
        s.rows.push((rc.address.clone(), label));
    }
    for rc in plan.resource_drift {
        if let Some(action) = classify(&rc.change.actions) {
            s.drift.push(ResourceDrift {
                address: rc.address,
                action,
                attributes: drift_attributes(&rc.change),
            });
        }
    }
    for c in plan.output_changes.values() {
        if classify(&c.actions).is_some() {
            s.output_changes += 1;
        }
    }
    Ok(s)
}

fn drift_attributes(change: &DriftValues) -> Vec<String> {
    let (Some(before), Some(after)) = (change.before.as_object(), change.after.as_object()) else {
        return Vec::new();
    };
    let names: BTreeSet<_> = before.keys().chain(after.keys()).collect();
    names
        .into_iter()
        .filter_map(|name| {
            let (old, new) = (before.get(name), after.get(name));
            if old == new {
                return None;
            }
            let name_display = Value::String(name.clone()).to_string();
            if known_non_sensitive(change.before_sensitive.as_ref(), name)
                && known_non_sensitive(change.after_sensitive.as_ref(), name)
            {
                if let (Some(old), Some(new)) = (scalar_drift_value(old), scalar_drift_value(new)) {
                    return Some(format!("{name_display}: {old} → {new}"));
                }
            }
            Some(format!("{name_display} changed"))
        })
        .collect()
}

fn known_non_sensitive(sensitive: Option<&Value>, name: &str) -> bool {
    match sensitive {
        Some(Value::Bool(false)) => true,
        Some(Value::Object(fields)) => matches!(fields.get(name), None | Some(Value::Bool(false))),
        _ => false,
    }
}

fn scalar_drift_value(value: Option<&Value>) -> Option<String> {
    // Terraform can mark individual descendants of complex values as sensitive.
    match value {
        Some(Value::Array(_) | Value::Object(_)) => None,
        Some(value) => Some(value.to_string()),
        None => Some("(absent)".to_string()),
    }
}

/// Make a resource address safe inside a Markdown table cell: `|` splits
/// cells even inside backticks, so it is escaped; line breaks end the row.
fn escape_table_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// Markdown table of the resource changes.
pub fn plan_summary_table(summary: &PlanSummary) -> String {
    if summary.rows.is_empty() {
        return String::new();
    }
    let mut out = String::from("| Resource | Action |\n|---|---|\n");
    for (addr, action) in &summary.rows {
        let sym: Vec<&str> = action
            .split('+')
            .map(|a| match a {
                "create" => "➕ create",
                "update" => "🔄 update",
                "delete" => "❌ delete",
                "replace" => "♻️ replace",
                "import" => "📥 import",
                "forget" => "forget (remove from state)",
                other => other,
            })
            .collect();
        out.push_str(&format!(
            "| `{}` | {} |\n",
            escape_table_cell(addr),
            sym.join(", ")
        ));
    }
    if summary.output_changes > 0 {
        out.push_str(&format!(
            "| _outputs_ | {} changed |\n",
            summary.output_changes
        ));
    }
    out
}

/// Summary parsed from apply or destroy output; the last match wins. Handles
/// `Resources: 1 added, 2 changed, 3 destroyed`, the import form
/// `Resources: 4 imported, 1 added, 2 changed, 3 destroyed` and the destroy
/// form `Resources: 3 destroyed`.
pub fn apply_summary_from_output(output: &str) -> Option<ApplySummary> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(
            r"Resources: (?:(\d+) imported, )?(?:(\d+) added, (\d+) changed, )?(\d+) destroyed",
        )
        .unwrap()
    });
    let mut last = None;
    for cap in re.captures_iter(output) {
        let num = |i: usize| {
            cap.get(i)
                .and_then(|m| m.as_str().parse().ok())
                .unwrap_or(0)
        };
        last = Some(ApplySummary {
            imported: num(1),
            added: num(2),
            changed: num(3),
            destroyed: num(4),
        });
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_plan() {
        let json = r#"{
          "resource_changes": [
            {"address": "aws_s3_bucket.a", "change": {"actions": ["create"]}},
            {"address": "aws_s3_bucket.b", "change": {"actions": ["no-op"]}},
            {"address": "aws_instance.c", "change": {"actions": ["delete", "create"]}},
            {"address": "aws_instance.d", "change": {"actions": ["update"]}},
            {"address": "aws_instance.e", "change": {"actions": ["delete"]}}
          ],
          "output_changes": {"x": {"actions": ["update"]}, "y": {"actions": ["no-op"]}}
        }"#;
        let s = plan_summary_from_json(json).unwrap();
        assert_eq!(
            (s.create, s.update, s.delete, s.replace, s.output_changes),
            (1, 1, 1, 1, 1)
        );
        assert!(!s.is_empty());
        assert!(plan_summary_table(&s).contains("aws_instance.c"));
    }

    #[test]
    fn table_escapes_pipes_in_addresses() {
        let json = r#"{
          "resource_changes": [
            {"address": "module.x[\"a|b\"].aws_s3_bucket.this", "change": {"actions": ["create"]}},
            {"address": "module.y[\"with space\"].aws_s3_bucket.this", "change": {"actions": ["update"]}}
          ]
        }"#;
        let s = plan_summary_from_json(json).unwrap();
        let table = plan_summary_table(&s);
        assert!(
            table.contains("| `module.x[\"a\\|b\"].aws_s3_bucket.this` | ➕ create |\n"),
            "{}",
            table
        );
        assert!(table.contains("| `module.y[\"with space\"].aws_s3_bucket.this` | 🔄 update |\n"));
        // Header, separator and exactly two data rows: nothing split.
        assert_eq!(table.lines().count(), 4);
        assert!(table.lines().skip(2).all(|l| l.matches(" | ").count() == 1));
    }

    #[test]
    fn counts_imports() {
        let json = r#"{
          "resource_changes": [
            {"address": "aws_iam_role.a", "change": {"actions": ["no-op"], "importing": {"id": "a"}}},
            {"address": "aws_iam_role.b", "change": {"actions": ["update"], "importing": {"id": "b"}}},
            {"address": "aws_iam_role.c", "change": {"actions": ["no-op"]}}
          ]
        }"#;
        let s = plan_summary_from_json(json).unwrap();
        assert_eq!((s.import, s.update, s.create), (2, 1, 0));
        assert!(!s.is_empty());
        assert_eq!(s.short(), "+0 ~1 -0 ±0 ↓2");
        let table = plan_summary_table(&s);
        assert!(table.contains("| `aws_iam_role.a` | 📥 import |"));
        assert!(table.contains("| `aws_iam_role.b` | 📥 import, 🔄 update |"));
        assert!(!table.contains("aws_iam_role.c"));
    }

    #[test]
    fn counts_state_removals_without_counting_updates_or_deletions() {
        let s = plan_summary_from_json(
            r#"{"resource_changes": [{"address":"github_repository.docs","change":{"actions":["forget"]}}]}"#,
        )
        .unwrap();

        assert_eq!(s.short(), "+0 ~0 -0 ±0 forget 1");
        assert!(!s.is_empty());
        assert!(plan_summary_table(&s)
            .contains("| `github_repository.docs` | forget (remove from state) |"));

        for actions in [r#"["forget","create"]"#, r#"["create","forget"]"#] {
            let json = format!(
                r#"{{"resource_changes": [{{"address":"example","change":{{"actions":{actions}}}}}]}}"#
            );
            let s = plan_summary_from_json(&json).unwrap();
            assert_eq!(s.short(), "+1 ~0 -0 ±0 forget 1");
        }
    }

    #[test]
    fn reports_drift_separately_and_hides_sensitive_values() {
        let json = r#"{
          "resource_changes": [
            {"address": "github_team_repository.docs", "change": {"actions": ["update"]}}
          ],
          "resource_drift": [
            {"address": "github_team_repository.docs", "change": {
              "actions": ["update"],
              "before": {"permission":"write","token":"old-secret","settings":{"token":"nested-old-secret"}},
              "after": {"permission":"admin","token":"new-secret","settings":{"token":"nested-new-secret"}},
              "before_sensitive": {},
              "after_sensitive": {"token":true,"settings":{"token":true}}
            }},
            {"address": "github_repository.docs", "change": {"actions": ["delete"]}}
          ]
        }"#;
        let s = plan_summary_from_json(json).unwrap();

        assert_eq!(s.short(), "+0 ~1 -0 ±0 drift 2");
        assert_eq!(s.rows.len(), 1);
        let drift = s.drift_output();
        assert!(drift.contains("github_team_repository.docs: update"));
        assert!(drift.contains(r#""permission": "write" → "admin""#));
        assert!(drift.contains("github_repository.docs: delete"));
        assert!(!drift.contains("secret"));
    }

    #[test]
    fn empty_plan() {
        let s = plan_summary_from_json(
            r#"{"resource_changes": [{"address":"a","change":{"actions":["no-op"]}}]}"#,
        )
        .unwrap();
        assert!(s.is_empty());
    }

    #[test]
    fn apply_summary() {
        assert_eq!(
            apply_summary_from_output(
                "Apply complete! Resources: 1 added, 2 changed, 3 destroyed."
            ),
            Some(ApplySummary {
                imported: 0,
                added: 1,
                changed: 2,
                destroyed: 3
            })
        );
        assert_eq!(apply_summary_from_output("nothing"), None);
        assert_eq!(
            apply_summary_from_output("Destroy complete! Resources: 4 destroyed."),
            Some(ApplySummary {
                destroyed: 4,
                ..Default::default()
            })
        );
        assert_eq!(
            apply_summary_from_output(
                "Apply complete! Resources: 67 imported, 0 added, 0 changed, 0 destroyed."
            ),
            Some(ApplySummary {
                imported: 67,
                ..Default::default()
            })
        );
    }
}
