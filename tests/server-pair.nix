# The two nodes of the tests that need a client: a domain controller (dc) and a client (client),
# on one network. The DC's address is on eth1 here, where the client can reach it. server-vm puts
# it on a dummy interface instead, which no other node can reach. The stand-ins for the
# deployment are the ones server-vm uses (fixtures/server-vm/prep.sh), which leaves the DC's
# address alone when the node already has it.
{ pkgs }:
let
  prep = pkgs.writeShellApplication {
    name = "samba-test-prep";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.iproute2
      pkgs.openssl
    ];
    text = builtins.readFile ./fixtures/server-vm/prep.sh;
  };
  dcAddress = "198.51.100.10";
  clientAddress = "198.51.100.20";
  # A second client, for the tests with two machines (client-ssh).
  secondClientAddress = "198.51.100.30";

  # A client at an address on the DC's network.
  clientAt = address: {
    environment = {
      etc."samba-test/krb5.conf".text = ''
        [libdefaults]
          default_realm = AD.EXAMPLE.COM
          dns_lookup_kdc = false
          dns_lookup_realm = false
        [realms]
          AD.EXAMPLE.COM = {
            kdc = ${dcAddress}
          }
      '';
      systemPackages = [
        pkgs.iproute2
        pkgs.krb5
        pkgs.openldap
        pkgs.python3
      ];
    };
    networking.interfaces.eth1.ipv4.addresses = [
      {
        inherit address;
        prefixLength = 24;
      }
    ];
    virtualisation = {
      cores = 1;
      memorySize = 1024;
    };
  };
in
{
  inherit
    clientAddress
    clientAt
    dcAddress
    secondClientAddress
    ;

  client = clientAt clientAddress;
  dc = {
    environment.systemPackages = [ pkgs.iproute2 ];
    imports = [ ../modules/server.nix ];
    networking.interfaces.eth1.ipv4.addresses = [
      {
        address = dcAddress;
        prefixLength = 24;
      }
    ];
    services.samba-dc.server = {
      adminPasswordFile = "/var/lib/samba-test/admin-password";
      domain = {
        netbiosName = "EXAMPLE";
        realm = "AD.EXAMPLE.COM";
      };
      enable = true;
      hostIp = dcAddress;
      reconcile.enable = false;
    };
    systemd.services.samba-test-prep = {
      after = [ "network-addresses-eth1.service" ];
      before = [
        "samba-dc-provision.service"
        "samba-dc.service"
      ];
      description = "Test stand-ins for the deployment: the DC address, certificates and passwords";
      serviceConfig = {
        ExecStart = "${prep}/bin/samba-test-prep";
        RemainAfterExit = true;
        Type = "oneshot";
      };
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-addresses-eth1.service" ];
    };
    virtualisation = {
      cores = 4;
      diskSize = 4096;
      memorySize = 3072;
    };
  };

}
