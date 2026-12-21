# The client module: Kerberos with a smart card, for a host whose users sign in to the DC's realm
# with a PIV card (a YubiKey, for example) and to web services over SPNEGO.
#
#   card (PIV) -> pcscd (PC/SC) -> PKCS#11 module (OpenSC) -> MIT kinit (PKINIT) -> the DC's KDC
#   Kerberos ticket -> browser (Negotiate) -> authentik (services.samba-dc.server.authentik)
#
# It writes /etc/krb5.conf (security.krb5) with the realm, its KDCs, the PKINIT trust anchor and
# the card as the default PKINIT identity, so `kinit <login>` asks for the card's PIN. It runs
# pcscd, and it tells Firefox and Chromium which hosts may receive a ticket.
#
# With join.enable the host joins the domain and its users sign in here:
#
#   samba-dc-join <user>: kinit as that user (card PIN or password) -> adcli join -> /etc/krb5.keytab
#   SSSD (AD provider, the computer account's keytab) -> users and groups (NSS), sign-in (PAM)
#   console sign-in: pam_sss asks for the card's PIN -> SSSD maps the certificate to the user by
#   altSecurityIdentities -> PKINIT with the KDC -> a ticket for the session
#
# The join uses the user's own credentials: the server's joinRight.groups grants the right to
# create computer accounts. SSSD starts once /etc/krb5.keytab exists.
#
# With ssh, one machine signs in to another with the user's ticket and no prompt:
#
#   laptop (ssh.client): kinit with the card -> TGT -> ticket for host/desktop -> ssh (GSS-API)
#   desktop (ssh.server): sshd checks it with /etc/krb5.keytab -> PAM account (SSSD: allowGroups)
#   ssh.client.delegate: the TGT goes along only to a host the DC trusts for delegation
#   (the server's delegation.hosts), which the KDC marks ok-as-delegate in its ticket.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.samba-dc.client;
  realm = lib.toUpper cfg.realm;
  domain = lib.toLower cfg.realm;
  hosts = cfg.browser.negotiateHosts;
  inherit (cfg) join ssh;
  card = cfg.smartCard.enable;
  pamSss = "${pkgs.sssd}/lib/security/pam_sss.so";
  # The PAM services where domain users sign in: the declared ones, and sshd with ssh.server.
  pamServices = lib.unique (join.pamServices ++ lib.optional ssh.server.enable "sshd");
  # The services SSSD lets use the card. greetd runs login's stack, so login's rules serve it,
  # but SSSD checks the name the stack was started under.
  cardServices = lib.unique (join.pamServices ++ lib.optional config.services.greetd.enable "greetd");
  # sssd.conf section names.
  domainSection = "domain/${domain}";
  certmapSection = "certmap/${domain}/samba-dc";
  hostFqdn = "${config.networking.hostName}.${
    if config.networking.domain != null then config.networking.domain else domain
  }";

  # Join with a user's own ticket: kinit asks for the card's PIN (or the password), then adcli
  # creates the computer account, owned by that user, and writes /etc/krb5.keytab.
  joinCommand = pkgs.writeShellApplication {
    name = "samba-dc-join";
    runtimeInputs = [
      config.security.krb5.package
      config.systemd.package
      pkgs.adcli
      pkgs.coreutils
    ];
    text = ''
      if [ "$(id -u)" != 0 ]; then
        echo "samba-dc-join: run it as root" >&2
        exit 1
      fi
      if [ $# -ne 1 ]; then
        echo "usage: samba-dc-join USER   (a user of ${realm} who may join machines)" >&2
        exit 2
      fi
      dir=$(mktemp -d)
      trap 'rm -rf "$dir"' EXIT
      export KRB5CCNAME="FILE:$dir/ccache"
      kinit "$1@${realm}"
      args=(
        --domain=${domain}
        --domain-realm=${realm}
        --host-fqdn=${hostFqdn}
        --login-ccache="$KRB5CCNAME"
        --verbose
        ${lib.concatMapStringsSep " " (name: "--add-service-principal=host/${name}") join.extraHostNames}
      )
      ${lib.optionalString (
        join.domainController != null
      ) "args+=(--domain-controller=${join.domainController})"}
      adcli join "''${args[@]}"
      systemctl restart sssd.service
      echo "samba-dc-join: joined ${domain} as ${hostFqdn}"
    '';
  };
in
{
  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !cfg.smartCard.enable || cfg.smartCard.caFile != null;
        message = "services.samba-dc.client.smartCard.enable needs smartCard.caFile, the CA that signs the DC's KDC certificate";
      }
      {
        assertion = !ssh.server.enable || join.enable;
        message = "services.samba-dc.client.ssh.server.enable needs join.enable: sshd checks tickets with the keytab the join writes";
      }
    ];

    environment = {
      # SSSD's p11_child finds the card's module through p11-kit.
      etc."pkcs11/modules/samba-dc-card.module" = lib.mkIf (join.enable && card) {
        text = "module: ${cfg.smartCard.pkcs11Module}\n";
      };
      systemPackages =
        lib.optional card pkgs.opensc
        ++ lib.optionals join.enable [
          joinCommand
          pkgs.adcli
        ];
    };

    programs = lib.mkMerge [
      (lib.mkIf (hosts != [ ]) {
        # The policies take effect where the browser is enabled; this module enables neither.
        chromium.extraOpts.AuthServerAllowlist = lib.concatStringsSep "," hosts;
        firefox.policies.Authentication.SPNEGO = hosts;
      })
      (lib.mkIf (ssh.client.enable || ssh.server.enable) {
        # One package for ssh and sshd (services.openssh.package follows it), built with GSS-API.
        ssh.package = lib.mkDefault pkgs.openssh_gssapi;
      })
      (lib.mkIf ssh.client.enable {
        # The ticket is offered only to these hosts. With delegate, the TGT goes along, but the
        # Kerberos library forwards it only where the KDC marks the host's ticket ok-as-delegate
        # (enforce_ok_as_delegate): the DC's delegation.hosts decides, not this host.
        ssh.hosts.${lib.concatStringsSep " " ssh.client.hostPatterns} = {
          GSSAPIAuthentication = true;
          GSSAPIDelegateCredentials = ssh.client.delegate;
          order = 900;
        };
      })
    ];

    security.krb5 = {
      enable = true;
      settings = {
        # Each host that gets a ticket belongs to the realm, so no DNS guess decides it.
        domain_realm = lib.genAttrs hosts (_: realm);
        libdefaults = {
          default_realm = realm;
          dns_canonicalize_hostname = false;
          dns_lookup_kdc = cfg.kdcs == [ ];
          dns_lookup_realm = false;
          rdns = false;
        }
        // lib.optionalAttrs ssh.client.delegate {
          # A TGT that may be forwarded, and only to a service the KDC marks ok-as-delegate.
          enforce_ok_as_delegate = true;
          forwardable = true;
        }
        // lib.optionalAttrs cfg.smartCard.enable {
          # The card is the identity `kinit` tries, and PKINIT (16) is tried before a password.
          pkinit_identities = "PKCS11:module_name=${cfg.smartCard.pkcs11Module}";
          preferred_preauth_types = "16";
        };
        realms.${realm} =
          lib.optionalAttrs (cfg.kdcs != [ ]) { kdc = cfg.kdcs; }
          // lib.optionalAttrs cfg.smartCard.enable {
            pkinit_anchors = "FILE:${cfg.smartCard.caFile}";
          };
      };
    };

    security.pam = lib.mkIf join.enable {
      # SSSD gets the ticket at sign-in; pam_krb5 would ask a second time.
      krb5.enable = lib.mkDefault false;
      services = lib.genAttrs pamServices (service: {
        makeHomeDir = true;
        # SSSD's answer is final for a user it knows. NixOS's own sss account rule is sufficient,
        # so a refusal (simple_allow_groups) falls through to pam_unix, which passes a local
        # account of the same name. Here a refusal ends the stack; a user SSSD does not know
        # (user_unknown, also returned while SSSD is not running) goes on to pam_unix.
        rules.account.samba-dc-access = lib.mkIf config.security.pam.services.${service}.useDefaultRules {
          control = "[success=done user_unknown=ignore authinfo_unavail=ignore ignore=ignore default=die]";
          modulePath = pamSss;
          order = config.security.pam.services.${service}.rules.account.sss.order - 10;
        };
        # The card is tried first. Without a card (authinfo_unavail), or for a user SSSD does not
        # know, the password rules follow; a card with a wrong PIN ends the attempt.
        # A service without NixOS's default rules (greetd's, which runs login's stack) gets none,
        # and neither does sshd from ssh.server: the card is in the remote user's reader.
        rules.auth.samba-dc-card =
          lib.mkIf
            (
              card && lib.elem service join.pamServices && config.security.pam.services.${service}.useDefaultRules
            )
            {
              control = "[success=done authinfo_unavail=ignore user_unknown=ignore ignore=ignore default=die]";
              modulePath = pamSss;
              order =
                let
                  auth = config.security.pam.services.${service}.rules.auth;
                in
                (if auth ? unix-early then auth.unix-early.order else auth.unix.order) - 10;
              settings.try_cert_auth = true;
            };
      });
    };

    # SSSD reads the card at sign-in from krb5_child, which runs as the user signing in but in no
    # session yet. pcsc-lite's polkit policy lets only active sessions reach the reader, so the
    # sign-in would be refused; this rule lets any local process reach it. The card still needs
    # its PIN. Only in effect where polkit is enabled.
    security.polkit.extraConfig = lib.mkIf (join.enable && card) ''
      polkit.addRule(function (action, subject) {
        if (action.id == "org.debian.pcsc-lite.access_pcsc" ||
            action.id == "org.debian.pcsc-lite.access_card") {
          return polkit.Result.YES;
        }
      });
    '';

    # sshd takes a Kerberos ticket (GSS-API) and nothing typed: these accounts have no password a
    # user knows, and the card is in the remote user's reader. The acceptor check is off, so sshd
    # accepts a ticket for any principal in /etc/krb5.keytab, which holds only this machine's own
    # (host/ for its short name, its FQDN and join.extraHostNames). With it on, sshd would accept
    # only host/<gethostname()>, which the join does not write when the host name is short.
    services.openssh = lib.mkIf ssh.server.enable {
      enable = true;
      settings = {
        GSSAPIAuthentication = true;
        # A forwarded TGT is removed when the session ends.
        GSSAPICleanupCredentials = true;
        GSSAPIStrictAcceptorCheck = false;
        KbdInteractiveAuthentication = lib.mkDefault false;
        PasswordAuthentication = lib.mkDefault false;
      };
    };

    services.pcscd.enable = lib.mkIf card true;

    services.sssd = lib.mkIf join.enable {
      enable = true;
      settings = {
        # The directory's default shell, /bin/bash, is not where NixOS keeps bash.
        nss = {
          allowed_shells = "*";
          shell_fallback = "/run/current-system/sw/bin/bash";
        };
        pam = lib.optionalAttrs card {
          pam_cert_auth = true;
          pam_cert_db_path = "${
            if cfg.smartCard.userCaFile != null then cfg.smartCard.userCaFile else cfg.smartCard.caFile
          }";
          pam_p11_allowed_services = lib.concatMapStringsSep ", " (s: "+${s}") cardServices;
        };
        sssd = {
          domains = domain;
          services = "nss, pam";
        };
      }
      // lib.listToAttrs [
        (lib.nameValuePair domainSection (
          {
            access_provider = if join.allowGroups == [ ] then "permit" else "simple";
            ad_domain = domain;
            cache_credentials = false;
            # The DC's DNS is not assumed to be the host's.
            dyndns_update = false;
            fallback_homedir = "/home/%u";
            id_provider = "ad";
            krb5_realm = realm;
            # The DC assigns uidNumber and gidNumber; they are used as they are.
            ldap_id_mapping = false;
            use_fully_qualified_names = false;
          }
          // lib.optionalAttrs (join.domainController != null) { ad_server = join.domainController; }
          // lib.optionalAttrs (join.allowGroups != [ ]) {
            simple_allow_groups = lib.concatStringsSep ", " join.allowGroups;
          }
        ))
      ]
      // lib.optionalAttrs card (
        lib.listToAttrs [
          # The reconciler pins each user's certificate as X509:<I>issuer<SR>serial: the issuer's
          # RDNs in DER order, and the serial's bytes reversed, in upper-case hex. The serial
          # templates need the LDAPU1 rule syntax.
          (lib.nameValuePair certmapSection {
            maprule = "LDAPU1:(altSecurityIdentities=X509:<I>{issuer_dn!ad_x500}<SR>{serial_number!hex_ur})";
            matchrule = "<KU>digitalSignature<EKU>clientAuth";
          })
        ]
      );
    };

    # Before the join there is no keytab, and SSSD's AD provider cannot start.
    systemd.services.sssd.unitConfig.ConditionPathExists = lib.mkIf join.enable "/etc/krb5.keytab";
  };

  options.services.samba-dc.client = {
    browser.negotiateHosts = lib.mkOption {
      default = [ ];
      description = "Hosts a browser may send a Kerberos ticket to (SPNEGO), such as authentik's services.samba-dc.server.authentik.hostName. Each is also mapped to the realm in krb5.conf. Written to Firefox's and Chromium's policies, which apply where programs.firefox or programs.chromium is enabled.";
      example = [ "auth.example.com" ];
      type = lib.types.listOf (lib.types.strMatching "[a-z0-9.-]+");
    };
    enable = lib.mkOption {
      default = false;
      description = "Configure Kerberos for the DC's realm on this host, with a smart card when smartCard.enable is on.";
      type = lib.types.bool;
    };
    join = {
      allowGroups = lib.mkOption {
        default = [ ];
        description = "The directory groups whose members may sign in here. Empty: every user of the domain.";
        example = [ "staff" ];
        type = lib.types.listOf lib.types.str;
      };
      domainController = lib.mkOption {
        default = null;
        description = "The DC's host name, as its certificate and its ldap/ principal name it. Null: found in DNS (the domain's SRV records).";
        example = "dc1.ad.example.com";
        type = lib.types.nullOr (lib.types.strMatching "[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+");
      };
      enable = lib.mkOption {
        default = false;
        description = "Join the domain, and let its users sign in here: SSSD looks them up, and with smartCard.enable they sign in with the card's PIN. Join once, as root, with `samba-dc-join <user>`, as a member of one of the server's joinRight.groups.";
        type = lib.types.bool;
      };
      extraHostNames = lib.mkOption {
        default = [ ];
        description = "Other names this machine is reached by, such as a Tailscale MagicDNS name. samba-dc-join adds host/<name> to the computer account and its keytab, so a client that connects by that name gets a ticket for it (ssh.server). Takes effect at the join: rejoin to change it.";
        example = [ "desktop.tailnet-name.ts.net" ];
        type = lib.types.listOf (lib.types.strMatching "[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+");
      };
      pamServices = lib.mkOption {
        default = [ "login" ];
        description = "The PAM services where users of the domain sign in. Each creates the home directory at first sign-in, makes SSSD's access decision (allowGroups) final, and with smartCard.enable asks for the card first. A lock screen that uses login's stack is covered by login. greetd runs login's stack, so it needs no entry: with services.greetd on, SSSD lets it use the card. Add a display manager with its own stack, such as sddm or lightdm. ssh.server adds sshd, without the card.";
        example = [
          "login"
          "sddm"
        ];
        type = lib.types.listOf lib.types.str;
      };
    };
    kdcs = lib.mkOption {
      default = [ ];
      description = "The KDCs of the realm, as host names or addresses. Empty: they are found in DNS (the DC's SRV records), which the host must then resolve against.";
      example = [ "198.51.100.10" ];
      type = lib.types.listOf lib.types.str;
    };
    realm = lib.mkOption {
      description = "The Kerberos realm: the server's domain.realm, such as AD.EXAMPLE.COM.";
      example = "AD.EXAMPLE.COM";
      type = lib.types.strMatching "[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+";
    };
    smartCard = {
      caFile = lib.mkOption {
        default = null;
        description = "The PEM CA certificate that signs the DC's KDC certificate (the server's pkinit.kdcCertificate). It holds no secret, so it may be a store path.";
        type = lib.types.nullOr (lib.types.either lib.types.path lib.types.str);
      };
      enable = lib.mkOption {
        default = false;
        description = "Sign in to the realm with a smart card: pcscd runs, and kinit uses the card's certificate over PKINIT and asks for its PIN.";
        type = lib.types.bool;
      };
      pkcs11Module = lib.mkOption {
        default = "${pkgs.opensc}/lib/opensc-pkcs11.so";
        defaultText = lib.literalExpression ''"''${pkgs.opensc}/lib/opensc-pkcs11.so"'';
        description = "The PKCS#11 module that reads the card. OpenSC's reads a YubiKey's PIV application; Yubico's libykcs11 is the alternative.";
        type = lib.types.str;
      };
      userCaFile = lib.mkOption {
        default = null;
        description = "The PEM CA certificate that signs the users' card certificates, which SSSD checks a card against at sign-in (join.enable). Null: caFile, when one CA signs both.";
        type = lib.types.nullOr (lib.types.either lib.types.path lib.types.str);
      };
    };
    ssh = {
      client = {
        delegate = lib.mkOption {
          default = false;
          description = "Forward the TGT to the hosts of hostPatterns, so a session there reaches other services as the user. Tickets become forwardable, and the Kerberos library forwards one only to a host the KDC marks ok-as-delegate: those the server's delegation.hosts names. root on such a host can act as the user for the ticket's lifetime.";
          type = lib.types.bool;
        };
        enable = lib.mkOption {
          default = false;
          description = "Sign in to the hosts of hostPatterns with the user's Kerberos ticket (GSS-API), with no key and no password. ssh and sshd come from openssh_gssapi.";
          type = lib.types.bool;
        };
        hostPatterns = lib.mkOption {
          default = [ "*.${lib.toLower cfg.realm}" ];
          defaultText = lib.literalExpression ''[ "*.''${lib.toLower realm}" ]'';
          description = "ssh_config Host patterns the ticket is offered to. The name connected to must be one the host's keytab holds (its FQDN in the realm, or one of its join.extraHostNames): krb5.conf does not canonicalise host names.";
          example = [
            "*.ad.example.com"
            "*.tailnet-name.ts.net"
          ];
          type = lib.types.listOf lib.types.str;
        };
      };
      server.enable = lib.mkOption {
        default = false;
        description = "Let domain users sign in over SSH with a Kerberos ticket (GSS-API), checked against the join's keytab. Password and keyboard-interactive sign-in are off by default. sshd joins the PAM services: home directories, and SSSD's access decision (join.allowGroups). Needs join.enable.";
        type = lib.types.bool;
      };
    };
  };
}
