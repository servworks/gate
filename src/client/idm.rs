use anyhow::Result;
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::{Value, json};

use crate::client::{encode_path_segment, http::ApiClient};

#[derive(Debug, Subcommand)]
pub enum IdmCommand {
    /// Manage Kanidm person accounts
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Manage Kanidm groups and memberships
    Group {
        #[command(subcommand)]
        command: GroupCommand,
    },
    /// Manage Kanidm OAuth2 / OIDC clients
    Oauth2 {
        #[command(subcommand)]
        command: Oauth2Command,
    },
}

#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// List Kanidm person accounts
    #[command(alias = "list")]
    Ls,
    /// Inspect one Kanidm person account
    #[command(aliases = ["get", "info", "view"])]
    Show { name: String },
    /// Create a Kanidm person account
    #[command(aliases = ["add", "new"])]
    Create {
        name: String,
        #[arg(long)]
        display_name: Option<String>,
    },
    /// Delete a Kanidm person account
    #[command(aliases = ["delete", "remove"])]
    Rm { name: String },
}

#[derive(Debug, Subcommand)]
pub enum GroupCommand {
    /// List Kanidm groups
    #[command(alias = "list")]
    Ls,
    /// Create a Kanidm group
    #[command(aliases = ["add", "new"])]
    Create { name: String },
    /// Manage group membership
    Member {
        #[command(subcommand)]
        command: GroupMemberCommand,
    },
    /// Delete a Kanidm group
    #[command(aliases = ["delete", "remove"])]
    Rm { name: String },
}

#[derive(Debug, Subcommand)]
pub enum GroupMemberCommand {
    /// Add a member to a Kanidm group
    Add { group: String, member: String },
    /// Remove a member from a Kanidm group
    #[command(aliases = ["delete", "remove"])]
    Rm { group: String, member: String },
}

#[derive(Debug, Subcommand)]
pub enum Oauth2Command {
    /// List Kanidm OAuth2 / OIDC clients
    #[command(alias = "list")]
    Ls,
    /// Show one Kanidm OAuth2 / OIDC client
    #[command(aliases = ["get", "info", "view"])]
    Show { name: String },
    /// Create an OAuth2 / OIDC client (confidential by default, or --public)
    #[command(aliases = ["add", "new"])]
    Create {
        name: String,
        display_name: String,
        origin: String,
        #[arg(long)]
        public: bool,
    },
    /// Fetch basic secret for an OAuth2 client
    #[command(alias = "show-secret")]
    Secret { name: String },
    /// Delete an OAuth2 / OIDC client
    #[command(aliases = ["delete", "remove"])]
    Rm { name: String },
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: IdmCommand) -> Result<()> {
    match cmd {
        IdmCommand::User { command } => run_user(api, global, command).await,
        IdmCommand::Group { command } => run_group(api, global, command).await,
        IdmCommand::Oauth2 { command } => run_oauth2(api, global, command).await,
    }
}

fn first_attr<'a>(entry: &'a Value, attr: &str) -> &'a str {
    entry
        .get("attrs")
        .and_then(|a| a.get(attr))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
        .unwrap_or("-")
}

pub async fn run_user(api: &ApiClient, global: &GlobalArgs, cmd: UserCommand) -> Result<()> {
    match cmd {
        UserCommand::Ls => {
            let val = api.get_json("/v1/person").await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["NAME", "DISPLAY_NAME", "UUID"]);
                if let Some(arr) = val.as_array() {
                    for row in arr {
                        t.row([
                            first_attr(row, "name"),
                            first_attr(row, "displayname"),
                            first_attr(row, "uuid"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        UserCommand::Show { name } => {
            let enc = encode_path_segment(&name);
            let val = api.get_json(&format!("/v1/person/{enc}")).await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Name", first_attr(&val, "name").to_owned()),
                        ("Display Name", first_attr(&val, "displayname").to_owned()),
                        ("UUID", first_attr(&val, "uuid").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        UserCommand::Create { name, display_name } => {
            let dn = display_name.unwrap_or_else(|| name.clone());
            let val = api
                .post_json(
                    "/v1/person",
                    &json!({ "attrs": { "name": [name], "displayname": [dn] } }),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Created user", name)], fmt);
            })
        }
        UserCommand::Rm { name } => {
            let enc = encode_path_segment(&name);
            api.delete(&format!("/v1/person/{enc}")).await?;
            let out = json!({ "deleted": name });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Deleted user", name)], fmt);
            })
        }
    }
}

pub async fn run_group(api: &ApiClient, global: &GlobalArgs, cmd: GroupCommand) -> Result<()> {
    match cmd {
        GroupCommand::Ls => {
            let val = api.get_json("/v1/group").await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["NAME", "UUID"]);
                if let Some(arr) = val.as_array() {
                    for row in arr {
                        t.row([first_attr(row, "name"), first_attr(row, "uuid")]);
                    }
                }
                t.print(fmt);
            })
        }
        GroupCommand::Create { name } => {
            let val = api
                .post_json("/v1/group", &json!({ "attrs": { "name": [name] } }))
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Created group", name)], fmt);
            })
        }
        GroupCommand::Member { command } => match command {
            GroupMemberCommand::Add { group, member } => {
                let enc = encode_path_segment(&group);
                let val = api
                    .post_json(&format!("/v1/group/{enc}/_attr/member"), &json!([member]))
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Group", group), ("Added", member)], fmt);
                })
            }
            GroupMemberCommand::Rm { group, member } => {
                let enc = encode_path_segment(&group);
                let val = api
                    .request_json(
                        reqwest::Method::DELETE,
                        &format!("/v1/group/{enc}/_attr/member"),
                        Some(&json!([member])),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Group", group), ("Removed", member)], fmt);
                })
            }
        },
        GroupCommand::Rm { name } => {
            let enc = encode_path_segment(&name);
            api.delete(&format!("/v1/group/{enc}")).await?;
            let out = json!({ "deleted": name });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Deleted group", name)], fmt);
            })
        }
    }
}

pub async fn run_oauth2(api: &ApiClient, global: &GlobalArgs, cmd: Oauth2Command) -> Result<()> {
    match cmd {
        Oauth2Command::Ls => {
            let val = api.get_json("/v1/oauth2").await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["NAME", "DISPLAY_NAME", "ORIGIN"]);
                if let Some(arr) = val.as_array() {
                    for row in arr {
                        t.row([
                            first_attr(row, "name"),
                            first_attr(row, "displayname"),
                            first_attr(row, "oauth2_rs_origin_landing"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        Oauth2Command::Show { name } => {
            let enc = encode_path_segment(&name);
            let val = api.get_json(&format!("/v1/oauth2/{enc}")).await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Name", first_attr(&val, "name").to_owned()),
                        ("Display Name", first_attr(&val, "displayname").to_owned()),
                        (
                            "Origin",
                            first_attr(&val, "oauth2_rs_origin_landing").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        Oauth2Command::Create {
            name,
            display_name,
            origin,
            public,
        } => {
            let path = if public {
                "/v1/oauth2/_public"
            } else {
                "/v1/oauth2/_basic"
            };
            let val = api
                .post_json(
                    path,
                    &json!({
                        "attrs": {
                            "name": [name],
                            "displayname": [display_name],
                            "oauth2_rs_origin_landing": [origin],
                        }
                    }),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("OAuth2 Client", name),
                        ("Type", if public { "public" } else { "basic" }.to_owned()),
                    ],
                    fmt,
                );
            })
        }
        Oauth2Command::Secret { name } => {
            let enc = encode_path_segment(&name);
            let val = api
                .get_json(&format!("/v1/oauth2/{enc}/_basic_secret"))
                .await?;
            emit_output(global, &val, |fmt| {
                let sec = val
                    .as_str()
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| val.to_string());
                print_kv(&[("Client", name), ("Secret", sec)], fmt);
            })
        }
        Oauth2Command::Rm { name } => {
            let enc = encode_path_segment(&name);
            api.delete(&format!("/v1/oauth2/{enc}")).await?;
            let out = json!({ "deleted": name });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Deleted OAuth2 client", name)], fmt);
            })
        }
    }
}
