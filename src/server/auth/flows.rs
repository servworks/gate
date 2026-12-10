pub use oath::flows::{PendingSshChallenge, PendingWebCode};

pub type AuthFlows = oath::flows::AuthFlows<crate::server::db::ssh_keys::StoredScope>;
