import argparse

from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from aclaudit import _sd as SD
from aclaudit import cli

BASE = "DC=corp,DC=local"
DOM = "S-1-5-21-1-2-3"
DA = DOM + "-512"
GETCH, GETCH_ALL = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
FORCE_PW, MEMBER = "00299570-246d-11d0-a768-00aa006e0529", "bf9679c0-0de6-11d0-a285-00aa003049e2"
KCL, GPLINK = "5b47d60f-6090-40b2-9f37-2a4de88f3063", "f30e3bbe-9ff0-11d1-b603-0000f80367c1"
USER_CLASS = "bf967aba-0de6-11d0-a285-00aa003049e2"
DDP = "{31B2F340-016D-11D2-945F-00C04FB984F9}"


def allow(sid, mask, ot="", flags=0, it=""):
    return SD.Ace(SD.ACCESS_ALLOWED_OBJECT if ot or it else SD.ACCESS_ALLOWED, flags, mask, sid, ot, it)


def sd(aces=(), owner=DA):
    return SD.build(owner, list(aces))


def user(name, rid, aces=(), owner=DA, groups=(), **kw):
    return FakeEntry("CN=%s,CN=Users,%s" % (name, BASE), objectClass=["top", "person", "user"], sAMAccountName=name,
                     objectSid=sid_bytes("%s-%d" % (DOM, rid)), nTSecurityDescriptor=sd(aces, owner), memberOf=list(groups), **kw)


def directory(extra=(), domain_aces=(), da_aces=(), alice_groups=(), token=None, gplink_domain="", with_sd=True):
    da_dn = "CN=Domain Admins,CN=Users," + BASE
    entries = [
        FakeEntry(BASE, objectClass=["top", "domain", "domainDNS"], objectSid=sid_bytes(DOM), nTSecurityDescriptor=sd(domain_aces),
                  gPLink=gplink_domain or "[LDAP://cn=%s,cn=policies,cn=system,%s;0]" % (DDP, BASE)),
        FakeEntry(da_dn, objectClass=["top", "group"], sAMAccountName="Domain Admins", objectSid=sid_bytes(DA), nTSecurityDescriptor=sd(da_aces)),
        user("admin1", 500, groups=[da_dn]),
        user("alice", 1105, groups=list(alice_groups), tokenGroups=[sid_bytes(s) for s in (token or [DOM + "-513"])]),
        FakeEntry("CN=Helpdesk,CN=Users," + BASE, objectClass=["top", "group"], sAMAccountName="Helpdesk", objectSid=sid_bytes(DOM + "-1300"),
                  nTSecurityDescriptor=sd()),
        FakeEntry("OU=Domain Controllers," + BASE, objectClass=["top", "organizationalUnit"], nTSecurityDescriptor=sd()),
        FakeEntry("CN=AdminSDHolder,CN=System," + BASE, objectClass=["top", "container"], nTSecurityDescriptor=sd()),
    ]
    entries += list(extra)
    if not with_sd:
        for e in entries:
            e.attrs.pop("ntsecuritydescriptor", None)
    return FakeDirectory(entries)


def run(monkeypatch, d, user_="alice", **kw):
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: d)
    a = argparse.Namespace(user=user_, password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2, all_edges=False)
    a.__dict__.update(kw)
    rows, findings = cli.audit("10.0.0.10", a)
    return rows, {f.check: f for f in findings}, findings


def test_clean_domain(monkeypatch):
    rows, by, _ = run(monkeypatch, directory())
    assert not by and rows[0]["principal"] == "-" and "no attack-path ACE" in rows[0]["target"]


def test_dcsync_needs_both_rights(monkeypatch):
    bob = DOM + "-1200"
    _, by, _ = run(monkeypatch, directory(extra=[user("bob", 1200)], domain_aces=[allow(bob, SD.CONTROL_ACCESS, GETCH)]))
    assert "acl-dcsync" not in by
    _, by, _ = run(monkeypatch, directory(extra=[user("MSOL_ab12", 1200)], domain_aces=[allow(bob, SD.CONTROL_ACCESS, GETCH),
                                                                                       allow(bob, SD.CONTROL_ACCESS, GETCH_ALL)]))
    f = by["acl-dcsync"]
    assert f.severity == "critical" and f.title == "MSOL_ab12 can DCSync" and "Entra Connect" in f.detail


def test_generic_all_on_domain_is_dcsync_and_control(monkeypatch):
    _, by, _ = run(monkeypatch, directory(extra=[user("bob", 1200)], domain_aces=[allow(DOM + "-1200", SD.FULL_CONTROL)]))
    assert by["acl-dcsync"].severity == "critical" and by["acl-domain-control"].evidence["right"] == "GenericAll"


def test_tier0_group_and_member(monkeypatch):
    hd = DOM + "-1300"
    extra = [user("victim_da", 1500, aces=[allow(hd, SD.CONTROL_ACCESS, FORCE_PW)], groups=["CN=Domain Admins,CN=Users," + BASE])]
    _, by, findings = run(monkeypatch, directory(extra=extra, da_aces=[allow(hd, SD.WRITE_PROP, MEMBER)]))
    t0 = [f for f in findings if f.check == "acl-tier0-control"]
    assert {f.evidence["right"] for f in t0} == {"AddMember", "ForceChangePassword"}
    assert all(f.severity == "critical" and f.evidence["principal"] == "Helpdesk" for f in t0)


def test_admins_self_and_creator_owner_are_ignored(monkeypatch):
    aces = [allow(DA, SD.FULL_CONTROL), allow("S-1-5-10", SD.WRITE_PROP), allow("S-1-3-0", SD.FULL_CONTROL),
            allow("S-1-5-32-544", SD.FULL_CONTROL), allow(DOM + "-500", SD.FULL_CONTROL)]
    extra = [user("carol", 1600, aces=aces + [allow(DOM + "-1600", SD.WRITE_PROP)])]  # the object's own SID
    _, by, _ = run(monkeypatch, directory(extra=extra, da_aces=aces))
    assert not by


def test_broad_group_control(monkeypatch):
    extra = [user("svc_app", 1700, aces=[allow(DOM + "-513", SD.FULL_CONTROL)])]
    rows, by, _ = run(monkeypatch, directory(extra=extra))
    f = by["acl-broad-control"]
    assert f.severity == "high" and "usable by the audit account" in f.title  # alice is in Domain Users
    assert rows[0]["usable_now"] is True


def test_delegation_hidden_unless_all_edges(monkeypatch):
    extra = [user("dave", 1800, aces=[allow(DOM + "-1300", SD.CONTROL_ACCESS, FORCE_PW)])]
    rows, by, _ = run(monkeypatch, directory(extra=extra))
    assert not by and rows[0]["principal"] == "-"
    rows, by, _ = run(monkeypatch, directory(extra=extra), all_edges=True)
    assert rows[0]["right"] == "ForceChangePassword" and rows[0]["severity"] == "info" and not by


def test_usable_delegation_is_bumped(monkeypatch):
    extra = [user("dave", 1800, aces=[allow(DOM + "-1300", SD.CONTROL_ACCESS, FORCE_PW)])]
    _, by, _ = run(monkeypatch, directory(extra=extra, token=[DOM + "-513", DOM + "-1300"]))
    f = by["acl-delegated-control"]
    assert f.severity == "medium" and f.evidence["usable_now"] and "right now" in f.detail


def test_inherit_only_and_wrong_class_are_skipped(monkeypatch):
    bob = DOM + "-1200"
    io = allow(bob, SD.FULL_CONTROL, flags=SD.INHERIT_ONLY_ACE)
    users_only = allow(bob, SD.FULL_CONTROL, flags=SD.INHERITED_ACE, it=USER_CLASS)
    _, by, _ = run(monkeypatch, directory(da_aces=[io, users_only]))  # Domain Admins is a group, not a user
    assert not by
    _, by, _ = run(monkeypatch, directory(extra=[user("victim", 1900, aces=[users_only], groups=["CN=Domain Admins,CN=Users," + BASE])]))
    assert by["acl-tier0-control"].evidence["right"] == "GenericAll"


def test_owner_of_tier0_and_computers(monkeypatch):
    bob = DOM + "-1200"
    pc = FakeEntry("CN=WS01,CN=Computers," + BASE, objectClass=["top", "user", "computer"], sAMAccountName="WS01$",
                   objectSid=sid_bytes(DOM + "-3001"), userAccountControl=4096, primaryGroupID=515, nTSecurityDescriptor=sd(owner=bob))
    extra = [user("bob", 1200), pc, user("victim_da", 1500, owner=bob, groups=["CN=Domain Admins,CN=Users," + BASE])]
    _, by, _ = run(monkeypatch, directory(extra=extra))
    assert by["acl-tier0-owner"].severity == "critical" and by["acl-tier0-owner"].evidence["targets"] == ["victim_da"]
    assert by["acl-computer-owners"].severity == "low" and "bob owns 1" in by["acl-computer-owners"].detail


def test_gpo_severity_by_link(monkeypatch):
    bob = DOM + "-1200"

    def gpo(guid, name):
        return FakeEntry("CN=%s,CN=Policies,CN=System,%s" % (guid, BASE), objectClass=["top", "container", "groupPolicyContainer"],
                         name=guid, displayName=name, nTSecurityDescriptor=sd([allow(bob, SD.GENERIC_WRITE)]))
    ou = FakeEntry("OU=Workstations," + BASE, objectClass=["top", "organizationalUnit"], nTSecurityDescriptor=sd(),
                   gPLink="[LDAP://cn={AAAA0000-0000-0000-0000-000000000001},cn=policies,cn=system,%s;0]" % BASE)
    extra = [user("bob", 1200), ou, gpo(DDP, "Default Domain Policy"), gpo("{AAAA0000-0000-0000-0000-000000000001}", "Workstation baseline"),
             gpo("{BBBB0000-0000-0000-0000-000000000002}", "Old test")]
    rows, _, findings = run(monkeypatch, directory(extra=extra))
    sev = {r["target"].split(" {")[0]: r["severity"] for r in rows if r["target_type"] == "gpo"}
    assert sev == {"GPO Default Domain Policy": "critical", "GPO Workstation baseline": "high", "GPO Old test": "low"}
    linked = [f for f in findings if f.check == "acl-gpo-control" and f.severity == "high"][0]
    assert "OU=Workstations" in linked.detail


def test_gplink_on_domain_controllers_ou(monkeypatch):
    d = directory(extra=[user("bob", 1200)])
    dcou = next(e for e in d.entries if e.dn.startswith("OU=Domain Controllers"))
    dcou.attrs["ntsecuritydescriptor"] = [sd([allow(DOM + "-1200", SD.WRITE_PROP, GPLINK)])]
    _, by, _ = run(monkeypatch, d)
    assert by["acl-tier0-control"].evidence["right"] == "WriteGPLink" and by["acl-tier0-control"].severity == "critical"


def test_adminsdholder(monkeypatch):
    d = directory(extra=[user("bob", 1200)])
    h = next(e for e in d.entries if e.dn.startswith("CN=AdminSDHolder"))
    h.attrs["ntsecuritydescriptor"] = [sd([allow(DOM + "-1200", SD.WRITE_PROP, KCL)])]
    _, by, _ = run(monkeypatch, d)
    assert by["acl-adminsdholder"].severity == "critical" and "SDProp" in by["acl-adminsdholder"].detail


def test_gmsa_readers(monkeypatch):
    gmsa = FakeEntry("CN=gmsa_web,CN=Managed Service Accounts," + BASE,
                     objectClass=["top", "user", "computer", "msDS-GroupManagedServiceAccount"], sAMAccountName="gmsa_web$",
                     objectSid=sid_bytes(DOM + "-4000"), nTSecurityDescriptor=sd(),
                     **{"msDS-GroupMSAMembership": SD.build("S-1-5-32-544", [allow(DOM + "-515", 0xF01FF), allow(DOM + "-1300", 0xF01FF)])})
    rows, by, findings = run(monkeypatch, directory(extra=[gmsa]))
    assert by["acl-gmsa-readers"].severity == "critical" and by["acl-gmsa-readers"].evidence["principal"] == "Domain Computers"
    assert not any(f.check == "acl-gmsa-readers" and f.evidence["principal"] == "Helpdesk" for f in findings)  # a named group: info row


def test_unreadable_descriptors(monkeypatch):
    _, by, _ = run(monkeypatch, directory(with_sd=False))
    assert set(by) == {"acl-unreadable"}


def test_ace_edges():
    cls = ["top", "user"]
    assert cli.ace_edges(allow("S-1-5-21-9-9-9-1", SD.GENERIC_WRITE), cls) == ["GenericWrite"]
    assert cli.ace_edges(allow("S-1-5-21-9-9-9-1", SD.WRITE_PROP | SD.READ_PROP | SD.SELF), cls) == ["GenericWrite"]
    assert cli.ace_edges(allow("x", SD.WRITE_PROP, KCL), cls) == ["AddKeyCredentialLink"]
    assert cli.ace_edges(allow("x", SD.SELF, MEMBER), ["group"]) == ["AddSelf"]
    assert cli.ace_edges(allow("x", SD.WRITE_DAC | SD.WRITE_OWNER), cls) == ["WriteDacl", "WriteOwner"]
    assert cli.ace_edges(allow("x", SD.CONTROL_ACCESS), cls) == ["AllExtendedRights"]
    assert cli.ace_edges(allow("x", SD.READ_PROP), cls) == []
    deny = SD.Ace(SD.ACCESS_DENIED, 0, SD.FULL_CONTROL, "x")
    assert cli.ace_edges(deny, cls) == []


def test_needs_account(capsys):
    assert cli.main(["10.0.0.10", "-q"]) == 2


# --- final pass: CreateChild on OUs / containers -------------------------------------------------------------------------
COMPUTER_CLASS = "bf967a86-0de6-11d0-a285-00aa003049e2"


def test_create_child_edges(monkeypatch):
    ws = FakeEntry("OU=Workstations," + BASE, objectClass=["top", "organizationalUnit"],
                   nTSecurityDescriptor=sd([allow(DOM + "-513", SD.CREATE_CHILD, ot=COMPUTER_CLASS),
                                            allow(DOM + "-1300", SD.CREATE_CHILD)]))
    dc_ou = FakeEntry("OU=Domain Controllers," + BASE, objectClass=["top", "organizationalUnit"],
                      nTSecurityDescriptor=sd([allow(DOM + "-1300", SD.CREATE_CHILD, ot=COMPUTER_CLASS)]))
    d = directory(extra=[ws])
    d.entries = [e for e in d.entries if not e.dn.startswith("OU=Domain Controllers")] + [dc_ou]
    rows, by, _ = run(monkeypatch, d, all_edges=True)
    got = {(r["principal"], r["right"], r["target"].split(",")[0]): r["severity"] for r in rows if r["right"].startswith("Create")}
    assert got[("Domain Users", "CreateComputer", "OU=Workstations")] == "high"
    assert got[("Helpdesk", "CreateChild", "OU=Workstations")] == "low"
    assert got[("Helpdesk", "CreateComputer", "OU=Domain Controllers")] == "critical"
    # an ACE for another class (e.g. contact) is not an edge
    a = allow(DOM + "-1300", SD.CREATE_CHILD, ot="5cb41ed0-0e4c-11d0-a286-00aa003049e2")
    assert cli.ace_edges(a, ["organizationalUnit"]) == []
    assert cli.ace_edges(allow(DOM + "-1300", SD.CREATE_CHILD), ["user"]) == []
