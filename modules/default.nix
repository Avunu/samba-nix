# The samba-nix NixOS modules: the domain controller (server.nix) and the smart-card
# Kerberos client (client.nix). authentik.nix is apart: it needs authentik-nix's module.
{
  imports = [
    ./server.nix
    ./client.nix
  ];
}
