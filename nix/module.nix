self:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.gate;
  tomlFormat = pkgs.formats.toml { };
  baseSettings = lib.recursiveUpdate ({
    listen = cfg.listen;
    origin = cfg.origin;
    domain = cfg.domain;
    database.url = cfg.databaseUrl;
    kanidm = {
      enabled = cfg.kanidm.enable;
      db-path = "/var/lib/gate/kanidm.db";
      internal-bind = cfg.kanidm.internalBind;
      admin-sock = "/run/gate/kanidm-admin.sock";
      enable-ui = cfg.kanidm.enableUi;
      threads = cfg.kanidm.threads;
    } // lib.optionalAttrs (cfg.kanidm.ldapListen != null) {
      ldap-listen = cfg.kanidm.ldapListen;
    } // lib.optionalAttrs cfg.kanidm.onlineBackup.enable {
      online-backup = {
        enabled = true;
        path = cfg.kanidm.onlineBackup.path;
        schedule = cfg.kanidm.onlineBackup.schedule;
        versions = cfg.kanidm.onlineBackup.versions;
      };
    };
    auth = lib.optionalAttrs (cfg.mldsa65SecretFile != null || cfg.hs512SecretFile != null) {
      token = {
        issuer = cfg.issuer;
        audience = cfg.audience;
        require-registered-jti = cfg.requireRegisteredJti;
      }
      // lib.optionalAttrs (cfg.mldsa65SecretFile != null) {
        mldsa65-secret-file = "/run/credentials/gate.service/token-mldsa65";
      }
      // lib.optionalAttrs (cfg.hs512SecretFile != null) {
        hs512-secret-file = "/run/credentials/gate.service/token-hs512";
      };
    };
    forward-auth = {
      login-url = cfg.forwardAuth.loginUrl;
      admin-group = cfg.forwardAuth.adminGroup;
    } // lib.optionalAttrs (cfg.forwardAuth.proxySecretFile != null) {
      proxy-secret-file = "/run/credentials/gate.service/forward-proxy-secret";
    };
  } // lib.optionalAttrs (cfg.tlsCertFile != null && cfg.tlsKeyFile != null) {
    tls = {
      cert-file = "/run/credentials/gate.service/tls-cert";
      key-file = "/run/credentials/gate.service/tls-key";
    };
  }) cfg.settings;

  configFile = tomlFormat.generate "gate-server.toml" baseSettings;

  credentials =
    lib.optional (cfg.mldsa65SecretFile != null) "token-mldsa65:${cfg.mldsa65SecretFile}"
    ++ lib.optional (cfg.hs512SecretFile != null) "token-hs512:${cfg.hs512SecretFile}"
    ++ lib.optional (cfg.forwardAuth.proxySecretFile != null) "forward-proxy-secret:${cfg.forwardAuth.proxySecretFile}"
    ++ lib.optional (cfg.tlsCertFile != null) "tls-cert:${cfg.tlsCertFile}"
    ++ lib.optional (cfg.tlsKeyFile != null) "tls-key:${cfg.tlsKeyFile}";

  gateAdminWrapper = pkgs.writeShellScriptBin "gate-admin" ''
    exec /run/current-system/sw/bin/systemd-run \
      --wait --pipe --collect --quiet \
      -p User=gate -p Group=gate \
      -p ReadWritePaths=/var/lib/gate -p ReadWritePaths=/run/gate \
      ${lib.concatMapStringsSep " " (c: "-p LoadCredential=${lib.escapeShellArg c}") credentials} \
      ${cfg.package}/bin/gate -f ${configFile} admin "$@"
  '';
in
{
  options.services.gate = {
    enable = lib.mkEnableOption "Gate Servworks identity provider and PQ JWS auth hub";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.gate;
      description = "Gate package to run.";
    };

    listen = lib.mkOption {
      type = lib.types.str;
      default = "[::]:8443";
      description = "Public listen address for Gate.";
    };

    origin = lib.mkOption {
      type = lib.types.str;
      default = "https://auth.servworks.dev";
      description = "Canonical external origin URL (used for WebAuthn and OIDC).";
    };

    domain = lib.mkOption {
      type = lib.types.str;
      default = "auth.servworks.dev";
      description = "Kanidm domain name.";
    };

    databaseUrl = lib.mkOption {
      type = lib.types.str;
      default = "sqlite:///var/lib/gate/gate.db";
      description = "Hub metadata database URL (sqlite:// or postgres://).";
    };

    issuer = lib.mkOption {
      type = lib.types.str;
      default = "https://auth.servworks.dev/";
      description = "JWT iss claim for minted Servworks PQ JWS tokens.";
    };

    audience = lib.mkOption {
      type = lib.types.str;
      default = "gate";
      description = "Expected JWT audience for Gate control-plane endpoints.";
    };

    requireRegisteredJti = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Reject tokens whose jti is absent from the local ledger.";
    };

    mldsa65SecretFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Runtime path to ML-DSA-65 private seed/key file (not in /nix/store).";
    };

    hs512SecretFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Runtime path to HS512 secret file (not in /nix/store).";
    };

    tlsCertFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional TLS certificate chain file path (not in /nix/store).";
    };

    tlsKeyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional TLS private key file path (not in /nix/store).";
    };

    kanidm = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Run embedded kanidmd_core inside Gate.";
      };
      internalBind = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:18443";
        description = "Loopback address for embedded Kanidm HTTPS listener.";
      };
      ldapListen = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional LDAPS bind address exposed by embedded Kanidm.";
      };
      enableUi = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable Kanidm's built-in web UI.";
      };
      threads = lib.mkOption {
        type = lib.types.int;
        default = 4;
        description = "Worker threads for embedded Kanidm.";
      };
      onlineBackup = {
        enable = lib.mkEnableOption "scheduled embedded Kanidm online backups";
        path = lib.mkOption {
          type = lib.types.str;
          default = "/var/lib/gate/backups";
          description = "Directory where online Kanidm backups are written.";
        };
        schedule = lib.mkOption {
          type = lib.types.str;
          default = "00 03 * * *";
          description = "Cron schedule for embedded Kanidm online backups.";
        };
        versions = lib.mkOption {
          type = lib.types.int;
          default = 7;
          description = "Number of backup versions to retain.";
        };
      };
    };

    forwardAuth = {
      proxySecretFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Runtime path to X-Proxy-Secret emitted by /api/v1/auth/forward.";
      };
      loginUrl = lib.mkOption {
        type = lib.types.str;
        default = "/ui/login";
        description = "Redirect target for unauthenticated HTML requests to /api/v1/auth/forward.";
      };
      adminGroup = lib.mkOption {
        type = lib.types.str;
        default = "servworks_admins";
        description = "Group name granting admin status in forward-auth and Servworks policies.";
      };
    };

    settings = lib.mkOption {
      type = tomlFormat.type;
      default = { };
      description = "Additional settings merged into gate server.toml.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      let
        notInStore = name: val: {
          assertion = val == null || !(lib.hasPrefix builtins.storeDir (toString val));
          message = "services.gate.${name} must not point into the Nix store.";
        };
      in
      [
        (notInStore "mldsa65SecretFile" cfg.mldsa65SecretFile)
        (notInStore "hs512SecretFile" cfg.hs512SecretFile)
        (notInStore "forwardAuth.proxySecretFile" cfg.forwardAuth.proxySecretFile)
        (notInStore "tlsCertFile" cfg.tlsCertFile)
        (notInStore "tlsKeyFile" cfg.tlsKeyFile)
      ];

    users.users.gate = {
      isSystemUser = true;
      group = "gate";
      home = "/var/lib/gate";
    };
    users.groups.gate = { };

    environment.systemPackages = [ cfg.package gateAdminWrapper ];

    systemd.services.gate = {
      description = "Gate Servworks Identity & Auth Hub";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        User = "gate";
        Group = "gate";
        ExecStart = "${cfg.package}/bin/gate serve -f ${configFile}";
        Restart = "on-failure";
        RestartSec = "5s";
        StateDirectory = "gate";
        StateDirectoryMode = "0750";
        RuntimeDirectory = "gate";
        RuntimeDirectoryMode = "0750";
        LoadCredential = credentials;
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = false;
        CapabilityBoundingSet = "";
      };
    };
  };
}
