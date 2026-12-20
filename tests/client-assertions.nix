# The SSH and PAM wiring of modules/client.nix, evaluated. No VM runs; client-ssh runs the same
# settings between machines. It checks that:
#   - ssh.server without join.enable fails its assertion;
#   - sshd takes Kerberos tickets and no password, from a GSS-API build;
#   - every PAM service of the join, sshd included, makes SSSD's account decision final, ahead of
#     NixOS's own sufficient rule; sshd gets no card rule;
#   - forwardable and enforce_ok_as_delegate are in krb5.conf only with ssh.client.delegate;
#   - samba-dc-join adds a host/ principal for each join.extraHostNames.
# The check is client-assertions.
{ pkgs, checks }:
let
  inherit (pkgs) lib;

  # A joined host with a card, an SSH server and an SSH client.
  valid = {
    enable = true;
    join = {
      enable = true;
      extraHostNames = [ "desktop.tailnet.test" ];
    };
    realm = "AD.EXAMPLE.COM";
    smartCard = {
      caFile = "/etc/samba-test/root.pem";
      enable = true;
    };
    ssh = {
      client.enable = true;
      server.enable = true;
    };
  };

  evaluate =
    client:
    (import (pkgs.path + "/nixos/lib/eval-config.nix") {
      inherit pkgs;
      modules = [
        ../modules/client.nix
        {
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "none";
            fsType = "tmpfs";
          };
          networking.hostName = "desktop";
          system.stateVersion = "26.11";
        }
        { services.samba-dc.client = client; }
      ];
      system = null;
    }).config;

  failures =
    client:
    map (assertion: assertion.message) (
      lib.filter (assertion: !assertion.assertion) (evaluate client).assertions
    );

  config = evaluate valid;
  delegating = evaluate (lib.recursiveUpdate valid { ssh.client.delegate = true; });
  libdefaults = config.security.krb5.settings.libdefaults;
  pam = config.security.pam.services;
  access = service: pam.${service}.rules.account.samba-dc-access;
  sshd = config.services.openssh.settings;

  checksOk = {
    "a valid host fails no assertion" = failures valid == [ ];
    "delegate makes tickets forwardable, to ok-as-delegate hosts only" =
      delegating.security.krb5.settings.libdefaults.forwardable
      && delegating.security.krb5.settings.libdefaults.enforce_ok_as_delegate
      && delegating.programs.ssh.hosts."*.ad.example.com".GSSAPIDelegateCredentials;
    "login and sshd make SSSD's answer final" =
      lib.all
        (
          service:
          (access service).enable
          && (access service).order < pam.${service}.rules.account.sss.order
          && lib.hasInfix "user_unknown=ignore" (access service).control
          && lib.hasInfix "default=die" (access service).control
        )
        [
          "login"
          "sshd"
        ];
    "login keeps its card rule" = pam.login.rules.auth.samba-dc-card.enable;
    "no forwardable ticket by default" =
      !(libdefaults ? forwardable) && !(libdefaults ? enforce_ok_as_delegate);
    "ssh is built with GSS-API" = config.programs.ssh.package.withKerberos;
    "ssh.server needs the join" = lib.any (lib.hasInfix "ssh.server.enable needs join.enable") (
      failures (lib.recursiveUpdate valid { join.enable = false; })
    );
    "sshd creates home directories" = pam.sshd.makeHomeDir;
    "sshd has no card rule" = !(pam.sshd.rules.auth.samba-dc-card.enable or false);
    "sshd takes no password" = !sshd.PasswordAuthentication && !sshd.KbdInteractiveAuthentication;
    "sshd takes tickets" = sshd.GSSAPIAuthentication && sshd.GSSAPICleanupCredentials;
    "the client does not delegate by default" =
      !config.programs.ssh.hosts."*.ad.example.com".GSSAPIDelegateCredentials;
    "the client offers its ticket to the realm's hosts" =
      config.programs.ssh.hosts."*.ad.example.com".GSSAPIAuthentication;
  };
  broken = lib.attrNames (lib.filterAttrs (_: ok: !ok) checksOk);

  join = lib.findFirst (
    pkg: (pkg.name or "") == "samba-dc-join"
  ) (throw "samba-dc-join is not installed") config.environment.systemPackages;
in
assert broken == [ ] || throw "client wiring is wrong: ${lib.concatStringsSep "; " broken}";
checks.script "client-assertions" { } ''
  # The access rule is in sshd's stack, before NixOS's sufficient sss rule.
  cp ${pkgs.writeText "sshd.pam" pam.sshd.text} sshd.pam
  grep -n '^account' sshd.pam
  strict=$(grep -n '^account.*default=die.*pam_sss.so' sshd.pam | cut -d: -f1)
  loose=$(grep -n '^account sufficient .*pam_sss.so' sshd.pam | cut -d: -f1)
  test -n "$strict" && test -n "$loose" && test "$strict" -lt "$loose"
  grep -qF -- '--add-service-principal=host/desktop.tailnet.test' ${join}/bin/samba-dc-join
  touch "$out"
''
