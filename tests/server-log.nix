# The DC's log of failed authentications, with services.samba-dc.server.logLevel set to
# "0 auth_audit:2 kerberos:3". A client makes one failed Kerberos sign-in (kinit, wrong
# password) and one failed LDAPS simple bind (wrong password). The DC sends its lines to syslog,
# and systemd-journald keeps them under the samba identifier. The test checks that the journal
# has a failure line for each, with the account, the client's address and the status. It checks
# that Samba's log file, /var/log/samba/log.samba, has none of those lines, because the file
# keeps only errors (file@0). It checks that the wrong password is in neither the journal nor
# the file.
# checks.nixosTest "server-log" gives the check vm-test-run-samba-nix-server-log.
{ pkgs, checks }:
let
  pair = import ./server-pair.nix { inherit pkgs; };
in
checks.nixosTest "server-log" {
  nodes = {
    client.imports = [ pair.client ];
    dc = {
      imports = [ pair.dc ];
      # The client reaches the KDC and LDAPS directly. The firewall has its own check.
      networking.firewall.enable = false;
      services.samba-dc.server.logLevel = "0 auth_audit:2 kerberos:3";
    };
  };
  testScript = ''
    import json
    import time

    start_all()
    dc.wait_for_unit("samba-dc.service")
    dc.wait_for_open_port(88, "${pair.dcAddress}")
    dc.wait_for_open_port(636, "${pair.dcAddress}")

    dc.wait_until_succeeds("samba-tool user create alice 'Alice-Good-Passphrase-2026!'")

    # The DC's CA, for the client's LDAPS check. The chain comes from the same test root.
    ca = dc.succeed("cat /var/lib/samba-test/tls/root.pem")
    client.succeed("cat > /etc/samba-test/root.pem <<'PEM'\n" + ca + "PEM\n")

    wrong = "Wrong-Passphrase-Canary-2026!"
    client.fail(
        f"printf '%s\\n' '{wrong}' | KRB5_CONFIG=/etc/samba-test/krb5.conf "
        "KRB5CCNAME=/tmp/krb5cc-test kinit alice@AD.EXAMPLE.COM"
    )
    client.fail(
        "LDAPTLS_CACERT=/etc/samba-test/root.pem ldapsearch -x "
        "-H ldaps://${pair.dcAddress} "
        "-D 'CN=alice,CN=Users,DC=ad,DC=example,DC=com' "
        f"-w '{wrong}' -b 'DC=ad,DC=example,DC=com' -s base dn"
    )

    # Samba's syslog lines: selected by SYSLOG_IDENTIFIER, which openlog sets to the program name,
    # samba (lib/util/debug.c, debug_syslog_reload). Each entry is one journal record.
    def journal_entries():
        return [
            json.loads(line)
            for line in dc.succeed("journalctl --no-pager -b -t samba -o json").splitlines()
            if line.strip()
        ]

    def failures(messages, service):
        # The audit line names the service, the account, the remote host and the status.
        return [
            message
            for message in messages
            if f"Auth: [{service}" in message
            and "alice" in message
            and "${pair.clientAddress}" in message
            and "status [NT_STATUS_WRONG_PASSWORD]" in message
        ]

    # journald stores what Samba sends with a delay, so the lines may appear a moment after the
    # failed sign-ins. Read the journal until both lines are there, for up to 60 seconds.
    for _ in range(60):
        entries = journal_entries()
        journal_messages = [entry["MESSAGE"] for entry in entries]
        kerberos = failures(journal_messages, "Kerberos KDC")
        ldap = failures(journal_messages, "LDAP,simple bind/TLS")
        if kerberos and ldap:
            break
        time.sleep(1)
    assert entries, "no journal entries for the samba identifier"
    assert all(entry.get("SYSLOG_IDENTIFIER") == "samba" for entry in entries)

    log_path = "/var/log/samba/log.samba"
    dc.succeed(f"test -e {log_path}")
    file_lines = dc.succeed(f"cat {log_path}").splitlines()

    print(f"journal: Kerberos failure lines {len(kerberos)}; LDAPS failure lines {len(ldap)}")
    for message in kerberos + ldap:
        print("JOURNAL " + message)
    for message in kerberos[:1] + ldap[:1]:
        index = next(i for i, entry in enumerate(entries) if entry["MESSAGE"] == message)
        record = entries[index]
        # Samba sends the timestamp and level as a header record, just before the message.
        header = entries[index - 1]
        print("HEADER RECORD " + header["MESSAGE"] + " (pid " + header.get("SYSLOG_PID", "?") + ")")
        print("RECORD " + json.dumps(record, indent=1, sort_keys=True))

    assert kerberos, "no failed Kerberos sign-in line for alice from the client in the journal"
    assert ldap, "no failed LDAPS simple bind line for alice from the client in the journal"

    # The routing: the same failure lines are not in the log file, which keeps only errors.
    file_failures = failures(file_lines, "Kerberos KDC") + failures(file_lines, "LDAP,simple bind/TLS")
    print(f"log file {log_path}: {len(file_lines)} lines, {len(file_failures)} failure lines")
    for line in file_lines:
        print("FILE " + line)
    assert not file_failures, f"failure lines in {log_path}: {file_failures}"

    # The password: in neither the DC's journal for this boot nor the log file.
    boot_journal = dc.succeed("journalctl --no-pager -b")
    assert wrong not in boot_journal, "the wrong password appears in the journal"
    assert wrong not in "\n".join(file_lines), f"the wrong password appears in {log_path}"
  '';
}
