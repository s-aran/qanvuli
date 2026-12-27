use super::common::{close_database, open_database, print_json};

/// CLI arguments for `qanvuli graph`.
#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Rebuild identifier links from OSV relations.
    Rebuild,
}

/// Runs an identifier graph maintenance subcommand.
pub async fn run(db_url: &str, args: Args) -> Result<(), String> {
    let db = open_database(db_url).await?;
    match args.command {
        Command::Rebuild => {
            db.rebuild_identifier_graph()
                .await
                .map_err(|error| format!("failed to rebuild graph: {error}"))?;
            print_json(&serde_json::json!({"ok": true}))?;
        }
    }
    close_database(db).await
}
