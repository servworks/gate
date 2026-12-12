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
      }
      // lib.optionalAttrs (cfg.verifyMldsa65PubkeyFiles != [ ]) {
        verify-mldsa65-pubkey-files = cfg.verifyMldsa65PubkeyFiles;
      };
    };
    forward-auth = {
      login-url = cfg.forwardAuth.loginUrl;
      admin-group = cfg.forwardAuth.adminGroup;
    } // lib.optionalAttrs (cfg.forwardAuth.proxySecretFile != null) {
      proxy-secret-file = "/run/credentials/gate.service/forward-proxy-secret";
    };
  } // lib.optionalAttrs (cfg.revocationWebhooks != [ ]) {
    revocation.webhooks = lib.imap0 (i: wh: {
      url = wh.url;
    } // lib.optionalAttrs (wh.secretFile != null) {
      secret-file = "/run/credentials/gate.service/revocation-wh-${toString i}-secret";
    } // lib.optionalAttrs (wh.bearerTokenFile != null) {
      bearer-token-file = "/run/credentials/gate.service/revocation-wh-${toString i}-bearer";
    }) cfg.revocationWebhooks;
  } // lib.optionalAttrs cfg.backup.s3.enable {
    backup = {
      s3 = {
        endpoint = cfg.backup.s3.endpoint;
        bucket = cfg.backup.s3.bucket;
        prefix = cfg.backup.s3.prefix;
        region = cfg.backup.s3.region;
        force-path-style = cfg.backup.s3.forcePathStyle;
      } // lib.optionalAttrs (cfg.backup.s3.accessKeyFile != null) {
        access-key-file = "/run/credentials/gate.service/backup-s3-access-key";
      } // lib.optionalAttrs (cfg.backup.s3.secretKeyFile != null) {
        secret-key-file = "/run/credentials/gate.service/backup-s3-secret-key";
      } // lib.optionalAttrs (cfg.backup.s3.credentialsUrl != null) {
        credentials-url = cfg.backup.s3.credentialsUrl;
      } // lib.optionalAttrs (cfg.backup.s3.tokenFile != null) {
        token-file = "/run/credentials/gate.service/backup-s3-token";
      } // lib.optionalAttrs (cfg.backup.s3.encryptionKeyFile != null) {
        encryption-key-file = "/run/credentials/gate.service/backup-s3-enc-key";
      } // lib.optionalAttrs (cfg.backup.s3.retentionCount != null) {
        retention-count = cfg.backup.s3.retentionCount;
      };
    } // lib.optionalAttrs (cfg.backup.intervalSecs != null) {
      interval-secs = cfg.backup.intervalSecs;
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
    ++ lib.optional (cfg.tlsKeyFile != null) "tls-key:${cfg.tlsKeyFile}"
    ++ lib.concatLists (lib.imap0 (i: wh:
      lib.optional (wh.secretFile != null) "revocation-wh-${toString i}-secret:${wh.secretFile}"
      ++ lib.optional (wh.bearerTokenFile != null) "revocation-wh-${toString i}-bearer:${wh.bearerTokenFile}"
    ) cfg.revocationWebhooks)
    ++ lib.optional (cfg.backup.s3.enable && cfg.backup.s3.accessKeyFile != null) "backup-s3-access-key:${cfg.backup.s3.accessKeyFile}"
    ++ lib.optional (cfg.backup.s3.enable && cfg.backup.s3.secretKeyFile != null) "backup-s3-secret-key:${cfg.backup.s3.secretKeyFile}"
    ++ lib.optional (cfg.backup.s3.enable && cfg.backup.s3.tokenFile != null) "backup-s3-token:${cfg.backup.s3.tokenFile}"
    ++ lib.optional (cfg.backup.s3.enable && cfg.backup.s3.encryptionKeyFile != null) "backup-s3-enc-key:${cfg.backup.s3.encryptionKeyFile}";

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

    verifyMldsa65PubkeyFiles = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional ML-DSA-65 public key files published in PQ JWKS for zero-downtime rotation.";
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
        default = if cfg.kanidm.enable && cfg.kanidm.enableUi then "/ui/login" else "/portal";
        description = "Redirect target for unauthenticated HTML requests to /api/v1/auth/forward.";
      };
      adminGroup = lib.mkOption {
        type = lib.types.str;
        default = "servworks_admins";
        description = "Group name granting admin status in forward-auth and Servworks policies.";
      };
    };

    logFormat = lib.mkOption {
      type = lib.types.enum [ "pretty" "json" ];
      default = "pretty";
      description = "Structured log format for Gate (sets GATE_LOG_FORMAT).";
    };

    revocationWebhooks = lib.mkOption {
      type = lib.types.listOf (lib.types.submodule {
        options = {
          url = lib.mkOption {
            type = lib.types.str;
            description = "Revocation webhook receiver URL (e.g. https://svc/api/v1/internal/revocations).";
          };
          secretFile = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            description = "Runtime path to HMAC-SHA256 signing secret file (X-Oath-Signature-256).";
          };
          bearerTokenFile = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            description = "Optional runtime path to Bearer token file for webhook delivery.";
          };
        };
      });
      default = [ ];
      description = "Downstream revocation webhook receivers notified on token revocation.";
    };

    backup = {
      intervalSecs = lib.mkOption {
        type = lib.types.nullOr lib.types.int;
        default = null;
        description = "Optional scheduled SQLite-to-S3 backup interval in seconds.";
      };
      s3 = {
        enable = lib.mkEnableOption "generic S3-compatible backup uploads for gate";
        endpoint = lib.mkOption {
          type = lib.types.str;
          default = "";
          description = "S3-compatible endpoint URL.";
        };
        bucket = lib.mkOption {
          type = lib.types.str;
          default = "";
          description = "Target S3 bucket name.";
        };
        prefix = lib.mkOption {
          type = lib.types.str;
          default = "gate";
          description = "Optional key prefix inside the bucket.";
        };
        region = lib.mkOption {
          type = lib.types.str;
          default = "us-east-1";
          description = "S3 SigV4 region.";
        };
        forcePathStyle = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Use path-style S3 URLs.";
        };
        accessKeyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Runtime path to static S3 access key file (not in /nix/store).";
        };
        secretKeyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Runtime path to static S3 secret key file (not in /nix/store).";
        };
        credentialsUrl = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional ephemeral S3 credential exchange URL.";
        };
        tokenFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Runtime path to Bearer token file for credentialsUrl (not in /nix/store).";
        };
        encryptionKeyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional runtime path to 32-byte AES-256-GCM key file for client-side backup encryption (not in /nix/store).";
        };
        retentionCount = lib.mkOption {
          type = lib.types.nullOr lib.types.int;
          default = null;
          description = "Optional maximum number of backups to retain under the prefix.";
        };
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
        (notInStore "backup.s3.accessKeyFile" cfg.backup.s3.accessKeyFile)
        (notInStore "backup.s3.secretKeyFile" cfg.backup.s3.secretKeyFile)
        (notInStore "backup.s3.tokenFile" cfg.backup.s3.tokenFile)
        (notInStore "backup.s3.encryptionKeyFile" cfg.backup.s3.encryptionKeyFile)
      ] ++ lib.concatLists (lib.imap0 (i: wh: [
        (notInStore "revocationWebhooks[${toString i}].secretFile" wh.secretFile)
        (notInStore "revocationWebhooks[${toString i}].bearerTokenFile" wh.bearerTokenFile)
      ]) cfg.revocationWebhooks);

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
      environment = {
        GATE_LOG_FORMAT = cfg.logFormat;
      };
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
