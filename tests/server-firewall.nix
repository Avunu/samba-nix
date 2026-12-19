# The DC's firewall, with services.samba-dc.server.firewall.enable. From a client on the same
# network, TCP 88 and TCP 636 connect, and TCP 389, TCP 445 and UDP 88 do not. First the DC's
# listeners and its rule are checked, so that a refused port is refused because the firewall
# drops it and not because nothing listens there. checks.nixosTest "server-firewall" gives the
# check vm-test-run-samba-nix-server-firewall.
{ pkgs, checks }:
let
  pair = import ./server-pair.nix { inherit pkgs; };
  inherit (pair) dcAddress;
in
checks.nixosTest "server-firewall" {
  nodes = {
    client = {
      environment.etc."samba-test/udp-probe.py".source = ./fixtures/server-firewall/udp-probe.py;
      imports = [ pair.client ];
    };
    dc = {
      imports = [ pair.dc ];
      networking.firewall.enable = true;
      services.samba-dc.server.firewall.enable = true;
    };
  };
  testScript = ''
    start_all()
    dc.wait_for_unit("samba-dc.service")

    # The DC listens on each port the test probes, on its own address.
    dc.wait_until_succeeds("ss -H -tln | grep -q ' ${dcAddress}:389 '")
    dc.wait_until_succeeds("ss -H -tln | grep -q ' ${dcAddress}:445 '")
    dc.wait_until_succeeds("ss -H -tln | grep -q ' ${dcAddress}:88 '")
    dc.wait_until_succeeds("ss -H -tln | grep -q ' ${dcAddress}:636 '")
    dc.wait_until_succeeds("ss -H -uln | grep -q ' ${dcAddress}:88 '")

    def tcp_connects(port):
        status, _ = client.execute(f"timeout 5 bash -c 'exec 3<>/dev/tcp/${dcAddress}/{port}'")
        return status == 0

    results = {f"TCP {port}": tcp_connects(port) for port in (88, 389, 445, 636)}
    udp_status, udp_out = client.execute(
        "python3 /etc/samba-test/udp-probe.py ${dcAddress} 88 2>&1"
    )
    print(udp_out)
    # udp-probe.py exits 0 when the KDC answers, 1 when nothing arrives within three seconds, 2
    # when the port refuses, and 1 also after an uncaught exception, whose traceback has neither text.
    udp_answered = udp_status == 0 and "answered," in udp_out
    udp_quiet = udp_status in (1, 2) and ("no answer within" in udp_out or "refused" in udp_out)
    assert udp_answered or udp_quiet, f"UDP 88 probe: status {udp_status}, output: {udp_out}"
    results["UDP 88 answers"] = udp_answered
    for name, ok in results.items():
        print(f"RESULT {name}: {'connects' if ok else 'does not connect'}")

    expected = {
        "TCP 88": True,
        "TCP 389": False,
        "TCP 445": False,
        "TCP 636": True,
        "UDP 88 answers": False,
    }
    assert results == expected, f"firewall results {results} differ from {expected}"

    # The rule is the accept for TCP 88 and 636 to the DC's address. It is an
    # nftables rule in the input-allow chain, which the input chain jumps to for new connections.
    # The input chain's policy is drop, so a port with no rule is dropped.
    ruleset_status, ruleset = dc.execute("${pkgs.nftables}/bin/nft list ruleset")
    print("nft list ruleset:\n" + ruleset)

    def chain_rules(text, name):
        rules, inside = [], False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped == f"chain {name} {{":
                inside = True
            elif inside and stripped == "}":
                break
            elif inside:
                rules.append(stripped)
        return rules

    # nftables has no final refuse: the input chain's policy is drop, and new connections jump to
    # input-allow, where the accept is. So the order to check is that jump, and the policy.
    rule = "ip daddr ${dcAddress} tcp dport { 88, 636 } accept"
    input_rules = chain_rules(ruleset, "input")
    assert ruleset_status == 0 and rule in chain_rules(ruleset, "input-allow"), ruleset
    assert any("policy drop" in line for line in input_rules), input_rules
    assert any("new : jump input-allow" in line for line in input_rules), input_rules
  '';
}
