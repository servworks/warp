use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum NodeCommand {
    /// Enroll this node with a Warp control plane
    Enroll(crate::client::cli::cmds_bootstrap::EnrollArgs),
    /// Bring the local mesh data plane up
    Up,
    /// Bring the local mesh data plane down
    Down,
    /// Show node, daemon, and peer status
    Status(crate::client::cli::cmds::StatusArgs),
    /// Ping a mesh peer
    Ping(crate::client::cli::cmds::PingArgs),
    /// Inspect PeerDNS status
    Dns(DnsArgs),
    /// List or advertise mesh routes
    Route {
        #[command(subcommand)]
        command: RouteCommand,
    },
    /// Run mesh diagnostics
    Diag(crate::client::cli::cmds::DiagArgs),
    /// Run connectivity netcheck
    Netcheck(crate::client::cli::cmds::NetcheckArgs),
    /// Manage the local warp system service
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Reload the running agent configuration
    Reload(crate::client::cli::cmds::ReloadArgs),
    /// Validate local agent configuration
    Validate(crate::client::cli::cmds::ValidateArgs),
    /// Reset local node state
    Reset(crate::client::cli::cmds_bootstrap::ResetArgs),
    /// Stream local daemon events
    Events(crate::client::cli::cmds::EventsArgs),
    /// Check for or apply daemon updates
    #[command(disable_version_flag = true)]
    Update(crate::client::cli::cmds::UpdateArgs),
}

#[derive(Args, Debug)]
pub struct DnsArgs {
    #[command(subcommand)]
    pub command: Option<DnsCommand>,
    #[arg(long, env = "WARP_STATE_DIR")]
    pub state_dir: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum DnsCommand {
    /// Show PeerDNS status
    Status(crate::client::cli::cmds::DnsStatusArgs),
}

#[derive(Subcommand, Debug)]
pub enum RouteCommand {
    /// List active subnet, hostname, and exit routes
    #[command(alias = "list")]
    Ls(crate::client::cli::cmds::RouteListArgs),
    /// Advertise a subnet route
    Add(crate::client::cli::cmds::RouteAddArgs),
}

#[derive(Subcommand, Debug)]
pub enum ServiceCommand {
    Install,
    Uninstall,
    Start,
    Stop,
    Restart,
    Status,
}

#[derive(Subcommand, Debug)]
pub enum MeshCommand {
    /// Share a local port privately over the mesh
    Share {
        #[command(subcommand)]
        command: crate::client::cli::cmds::ShareCommand,
    },
    /// Expose a local port publicly through a Warp edge
    Tunnel {
        #[command(subcommand)]
        command: crate::client::cli::cmds::MeshTunnelCommand,
    },
    /// Mesh SSH client, sessions, recordings, and OpenSSH helpers
    Ssh {
        #[command(subcommand)]
        command: crate::client::cli::cmds_ssh::MeshSshCommand,
    },
    /// Peer-to-peer file transfer over the mesh
    Send {
        #[command(subcommand)]
        command: crate::client::cli::cmds_send::SendCommand,
    },
    /// Direct P2P mesh networking without a control plane
    Direct {
        #[command(subcommand)]
        command: crate::client::cli::cmds_direct::DirectCommand,
    },
}

pub fn init_logging(json_logs: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,warp::client::cli=debug"));
    let sub = tracing_subscriber::fmt().with_env_filter(filter);
    if json_logs {
        let _ = sub.json().try_init();
    } else {
        let _ = sub.try_init();
    }
}
