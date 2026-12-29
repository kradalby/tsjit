# callApp builds the package on the host's pkgs with the flake's pinned Go.
{ callApp }:
{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
let
  cfg = config.services.tsjit;

  # Never from the store, which every user can read.
  secretPath = lib.types.pathWith { inStore = false; };
in
{
  options.services.tsjit = {
    enable = lib.mkEnableOption "tsjit, just-in-time access for a tailnet";

    package = lib.mkOption {
      type = lib.types.package;
      default = callApp pkgs;
      defaultText = lib.literalMD "tsjit built on the host's nixpkgs with the flake's pinned Go";
      description = "tsjit package to use.";
    };

    hostname = lib.mkOption {
      type = lib.types.str;
      default = "tsjit";
      description = "Name of the node on the tailnet.";
    };

    baseUrl = lib.mkOption {
      type = lib.types.str;
      example = "https://tsjit.example.ts.net";
      description = "Where people find the page: the node's full MagicDNS name. Agents find the API on the same name, port 8443.";
    };

    listenAddr = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1:8443";
      description = "Local address that kra/web needs. It serves nothing: a local caller has no identity.";
    };

    tailscaleClientId = lib.mkOption {
      type = lib.types.str;
      description = "OAuth client with the scope devices:posture_attributes and nothing else.";
    };

    tailscaleClientSecretFile = lib.mkOption {
      type = secretPath;
      description = "Secret of the OAuth client. systemd reads it as root.";
    };

    discordWebhookFile = lib.mkOption {
      type = secretPath;
      description = "Discord webhook that hears of new requests. systemd reads it as root.";
    };

    authKeyFile = lib.mkOption {
      type = secretPath;
      description = "Tailscale auth key, used for the first login. The file must stay: systemd reads it as root at every start.";
    };

    environment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        TSJIT_CONTROL_URL = "https://headscale.example.com";
      };
      description = "More TSJIT_* settings, see config/config.go.";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services.tsjit = {
      description = "Just-in-time access for a tailnet";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];

      environment = {
        TS_NO_LOGS_NO_SUPPORT = lib.mkDefault "true";
        TSJIT_HOSTNAME = cfg.hostname;
        TSJIT_BASE_URL = cfg.baseUrl;
        TSJIT_LISTEN_ADDR = cfg.listenAddr;
        TSJIT_STATE_DIR = "%S/tsjit";
        TSJIT_AUTH_KEY_FILE = "%d/tskey";
        TSJIT_TAILSCALE_CLIENT_ID = cfg.tailscaleClientId;
        TSJIT_TAILSCALE_CLIENT_SECRET_FILE = "%d/tailscale";
        TSJIT_DISCORD_WEBHOOK_FILE = "%d/discord";
      }
      // cfg.environment;

      serviceConfig = {
        ExecStart = utils.escapeSystemdExecArgs [
          (lib.getExe cfg.package)
          "serve"
        ];
        LoadCredential = [
          "tskey:${cfg.authKeyFile}"
          "tailscale:${cfg.tailscaleClientSecretFile}"
          "discord:${cfg.discordWebhookFile}"
        ];
        DynamicUser = true;
        StateDirectory = "tsjit";
        StateDirectoryMode = "0700";
        UMask = "0077";
        Restart = "always";
        RestartSec = 5;
        KillMode = "mixed";
        # An answer that is on its way to Tailscale gets to finish, to undo what
        # it opened and to see if that worked, each with its own time limit.
        TimeoutStopSec = 105;

        AmbientCapabilities = "";
        CapabilityBoundingSet = "";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RemoveIPC = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_NETLINK"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = "@system-service";
      };
    };
  };
}
