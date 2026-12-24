# The DC after a reboot. The state directory outlives it, with the last start's LDAP sockets in
# it: they are files, and Samba does not remove them when it stops. samba-dc-configure starts
# right after samba-dc, so it can find the old privileged socket before Samba has replaced it.
# The test checks that configure and the reconciler succeed on the second start and that what
# they set up is there, after a clean shutdown and after a power cut.
# checks.nixosTest "server-reboot" gives the check vm-test-run-samba-nix-server-reboot.
{ pkgs, checks }:
let
  inherit (pkgs) lib;
  pair = import ./server-pair.nix { inherit pkgs; };
in
checks.nixosTest "server-reboot" {
  nodes.dc = {
    imports = [ pair.dc ];
    services.samba-dc.server = {
      groups.staff.gidNumber = 10001;
      # server-pair turns it off.
      reconcile.enable = lib.mkForce true;
      users.alice = {
        gidNumber = 10001;
        mail = "alice@example.com";
        uidNumber = 10001;
      };
    };
    # One DC and nothing beside it, so less than server-pair gives: CI starts every VM test at
    # once.
    virtualisation = {
      cores = lib.mkForce 2;
      memorySize = lib.mkForce 1536;
    };
  };
  testScript = ''
    SOCKET = "/var/lib/samba/private/ldap_priv/ldapi"

    def applied(boot):
        with subtest(f"configure and the reconciler succeed: {boot}"):
            dc.wait_for_unit("samba-dc.service")
            # Running, or degraded by a unit that failed: either ends the wait.
            dc.execute("systemctl is-system-running --wait", timeout=600)
            for unit in ["samba-dc-configure", "samba-dc-reconcile"]:
                state = dc.succeed(
                    f"systemctl show {unit} -p Result -p ExecMainExitTimestampMonotonic"
                )
                log = dc.succeed(f"journalctl -b -u {unit} --no-pager | tail -n 40")
                assert "Result=success" in state, state + log
                assert "ExecMainExitTimestampMonotonic=0" not in state, state + log
            dc.succeed("samba-tool user show alice | grep -q '^uidNumber: 10001$'")

    dc.start()
    applied("the first start, which provisions")

    dc.shutdown()
    dc.start()
    applied("after a clean shutdown")

    # A socket is there whatever stopped the DC last, so this start has one to trip over too.
    dc.succeed(f"test -S {SOCKET}; sync")
    dc.crash()
    dc.start()
    applied("after a power cut")
  '';
}
