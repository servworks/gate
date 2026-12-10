use anyhow::Result;
use clap::Subcommand;
use serde_json::json;

use crate::client::http::{ApiClient, print_json};

#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// List Kanidm person accounts
    List,
    /// Inspect one Kanidm person account
    Get { name: String },
    /// Create a Kanidm person account
    Create {
        name: String,
        #[arg(long)]
        display_name: Option<String>,
    },
    /// Delete a Kanidm person account
    Delete { name: String },
}

#[derive(Debug, Subcommand)]
pub enum GroupCommand {
    /// List Kanidm groups
    List,
    /// Create a Kanidm group
    Create { name: String },
    /// Add members to a Kanidm group
    AddMember { group: String, member: String },
    /// Remove members from a Kanidm group
    RemoveMember { group: String, member: String },
    /// Delete a Kanidm group
    Delete { name: String },
}

#[derive(Debug, Subcommand)]
pub enum Oauth2Command {
    /// List Kanidm OAuth2 / OIDC clients
    List,
    /// Show one Kanidm OAuth2 / OIDC client
    Get { name: String },
    /// Create a public OAuth2 / OIDC client
    CreatePublic {
        name: String,
        display_name: String,
        origin: String,
    },
    /// Create a confidential OAuth2 / OIDC client
    CreateBasic {
        name: String,
        display_name: String,
        origin: String,
    },
    /// Fetch basic secret for an OAuth2 client
    ShowSecret { name: String },
    /// Delete an OAuth2 / OIDC client
    Delete { name: String },
}

pub async fn run_user(api: &ApiClient, cmd: UserCommand) -> Result<()> {
    match cmd {
        UserCommand::List => print_json(&api.get_json("/v1/person").await?),
        UserCommand::Get { name } => {
            print_json(&api.get_json(&format!("/v1/person/{name}")).await?)
        }
        UserCommand::Create { name, display_name } => {
            let dn = display_name.unwrap_or_else(|| name.clone());
            let val = api
                .post_json(
                    "/v1/person",
                    &json!({ "attrs": { "name": [name], "displayname": [dn] } }),
                )
                .await?;
            print_json(&val)
        }
        UserCommand::Delete { name } => {
            api.delete(&format!("/v1/person/{name}")).await?;
            eprintln!("Deleted user {name}");
            Ok(())
        }
    }
}

pub async fn run_group(api: &ApiClient, cmd: GroupCommand) -> Result<()> {
    match cmd {
        GroupCommand::List => print_json(&api.get_json("/v1/group").await?),
        GroupCommand::Create { name } => {
            let val = api
                .post_json("/v1/group", &json!({ "attrs": { "name": [name] } }))
                .await?;
            print_json(&val)
        }
        GroupCommand::AddMember { group, member } => {
            let val = api
                .post_json(&format!("/v1/group/{group}/_attr/member"), &json!([member]))
                .await?;
            print_json(&val)
        }
        GroupCommand::RemoveMember { group, member } => {
            let val = api
                .request_json(
                    reqwest::Method::DELETE,
                    &format!("/v1/group/{group}/_attr/member"),
                    Some(&json!([member])),
                )
                .await?;
            print_json(&val)
        }
        GroupCommand::Delete { name } => {
            api.delete(&format!("/v1/group/{name}")).await?;
            eprintln!("Deleted group {name}");
            Ok(())
        }
    }
}

pub async fn run_oauth2(api: &ApiClient, cmd: Oauth2Command) -> Result<()> {
    match cmd {
        Oauth2Command::List => print_json(&api.get_json("/v1/oauth2").await?),
        Oauth2Command::Get { name } => {
            print_json(&api.get_json(&format!("/v1/oauth2/{name}")).await?)
        }
        Oauth2Command::CreatePublic {
            name,
            display_name,
            origin,
        } => {
            let val = api
                .post_json(
                    "/v1/oauth2/_public",
                    &json!({
                        "attrs": {
                            "name": [name],
                            "displayname": [display_name],
                            "oauth2_rs_origin_landing": [origin],
                        }
                    }),
                )
                .await?;
            print_json(&val)
        }
        Oauth2Command::CreateBasic {
            name,
            display_name,
            origin,
        } => {
            let val = api
                .post_json(
                    "/v1/oauth2/_basic",
                    &json!({
                        "attrs": {
                            "name": [name],
                            "displayname": [display_name],
                            "oauth2_rs_origin_landing": [origin],
                        }
                    }),
                )
                .await?;
            print_json(&val)
        }
        Oauth2Command::ShowSecret { name } => print_json(
            &api.get_json(&format!("/v1/oauth2/{name}/_basic_secret"))
                .await?,
        ),
        Oauth2Command::Delete { name } => {
            api.delete(&format!("/v1/oauth2/{name}")).await?;
            eprintln!("Deleted OAuth2 client {name}");
            Ok(())
        }
    }
}
