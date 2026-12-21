# What the client tests share for a smart card: the DC's test PKI, a SoftHSM token standing in for
# the card, and the test-script functions that put a user's certificate and key on the token.
# client-join and client-ssh import it.
{ pkgs }:
let
  # SSSD runs its card helper, p11_child, with a clean environment, so SOFTHSM2_CONF does not
  # reach it. This SoftHSM carries its configuration where it looks by default. p11_child also
  # skips a slot that is not removable, as a card reader's is; slots.removable makes SoftHSM's so.
  softhsmPackage = pkgs.softhsm.overrideAttrs (old: {
    postInstall =
      (old.postInstall or "")
      + "\n"
      + ''
        mkdir -p $out/etc
        printf 'directories.tokendir = /var/lib/softhsm/tokens/\nobjectstore.backend = file\nslots.removable = true\n' \
          > $out/etc/softhsm2.conf
      '';
  });
  softhsm = "${softhsmPackage}/lib/softhsm/libsofthsm2.so";

  # The DC's test PKI (fixtures/server-pkinit/pki.sh), run at boot by pkiService.
  pki = pkgs.writeShellApplication {
    name = "samba-test-pki";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.openssl
    ];
    text = builtins.readFile ./fixtures/server-pkinit/pki.sh;
  };

in
{
  inherit pki softhsm softhsmPackage;

  # The unit that makes the test PKI on the DC before Samba starts.
  pkiService = {
    before = [ "samba-dc.service" ];
    description = "Test-only PKI: a root CA, the KDC and user certificates";
    requiredBy = [ "samba-dc.service" ];
    serviceConfig = {
      ExecStart = "${pki}/bin/samba-test-pki init";
      RemainAfterExit = true;
      Type = "oneshot";
    };
    wantedBy = [ "multi-user.target" ];
  };

  # Test-script functions, in Python. copy_from_dc copies a file of the DC's PKI to a node, and
  # load_card puts a user's certificate and key on the node's token, under the user's name as its
  # label, so kinit can pick one (certlabel=<user>). The key leaves no copy behind.
  script = ''
    PKI = "/run/samba-test-pkinit"
    CLIENT = "/run/samba-test-client"
    MODULE = "${softhsm}"
    PIN = "246810"


    def copy_from_dc(node, name, mode="0600"):
        node.succeed(f"mkdir -p {CLIENT}")
        node.succeed(f"cat > {CLIENT}/{name} <<'PEM'\n" + dc.succeed(f"cat {PKI}/{name}") + "PEM\n")
        node.succeed(f"chmod {mode} {CLIENT}/{name}")


    def load_card(node, user, key_id):
        if node.execute(f"test -e {CLIENT}/root.pem")[0] != 0:
            copy_from_dc(node, "root.pem", "0644")
            node.succeed("mkdir -p /var/lib/softhsm/tokens")
            node.succeed(f"softhsm2-util --init-token --free --label piv --pin {PIN} --so-pin 13579135")
        copy_from_dc(node, f"{user}.pem")
        copy_from_dc(node, f"{user}.key")
        node.succeed(f"openssl pkey -in {CLIENT}/{user}.key -outform DER -out {CLIENT}/{user}.key.der")
        node.succeed(f"openssl x509 -in {CLIENT}/{user}.pem -outform DER -out {CLIENT}/{user}.der")
        tool = f"${pkgs.opensc}/bin/pkcs11-tool --module {MODULE} --login --pin {PIN}"
        node.succeed(f"{tool} --write-object {CLIENT}/{user}.key.der --type privkey --id {key_id} --label {user}")
        node.succeed(f"{tool} --write-object {CLIENT}/{user}.der --type cert --id {key_id} --label {user}")
        node.succeed(f"rm {CLIENT}/{user}.key {CLIENT}/{user}.key.der")
        # SSSD's krb5_child reads the card as the user who signs in. A card is reached through
        # pcscd; SoftHSM's token is files, which that user must be able to open.
        node.succeed("chmod -R a+rwX /var/lib/softhsm")
  '';
}
