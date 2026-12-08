"""ACLAudit — Active Directory ACL attack paths, read from the security descriptors any domain user can read:
DCSync rights outside the domain controllers, control of the domain object, AdminSDHolder, tier-0 groups, users
and DCs (GenericAll / GenericWrite / WriteDacl / WriteOwner / AddMember / ForceChangePassword / shadow credentials /
WriteSPN / RBCD), writable or re-linkable GPOs, broad groups (Everyone, Authenticated Users, Domain Users) with
control over any object, non-admin owners and gMSA password readers. Marks the paths the audit account itself can
use now. Read-only LDAP."""
from __future__ import annotations

import functools
import re
import struct

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _ldap as L
from . import _sd as SD

CLASS = {"user": "bf967aba-0de6-11d0-a285-00aa003049e2", "group": "bf967a9c-0de6-11d0-a285-00aa003049e2",
         "computer": "bf967a86-0de6-11d0-a285-00aa003049e2", "organizationalunit": "bf967aa5-0de6-11d0-a285-00aa003049e2",
         "grouppolicycontainer": "f30e3bc2-9ff0-11d1-b603-0000f80367c1", "domaindns": "19195a5b-6da0-11d0-afd3-00c04fd930c9",
         "msds-groupmanagedserviceaccount": "7b8b558a-93a5-4af7-adca-c017e67f1057", "container": "bf967a8b-0de6-11d0-a285-00aa003049e2"}
WP_EDGES = {"bf9679c0-0de6-11d0-a285-00aa003049e2": "AddMember", "f3a64788-5306-11d1-a9c5-0000f80367c1": "WriteSPN",
            "5b47d60f-6090-40b2-9f37-2a4de88f3063": "AddKeyCredentialLink", "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79": "WriteRBCD",
            "4c164200-20c0-11d0-a768-00aa006e0529": "WriteAccountRestrictions", "f30e3bbe-9ff0-11d1-b603-0000f80367c1": "WriteGPLink",
            "bf9679a8-0de6-11d0-a285-00aa003049e2": "WriteScriptPath", "00fbf30c-91fe-11d1-aebc-0000f80367c1": "WriteAltSecIdentities",
            "f30e3bc1-9ff0-11d1-b603-0000f80367c1": "WriteGPCFileSysPath"}
CR_EDGES = {"00299570-246d-11d0-a768-00aa006e0529": "ForceChangePassword", "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "GetChanges",
            "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "GetChangesAll"}
CONTROL = {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner"}
CREATABLE = {CLASS["computer"]: "Computer", CLASS["user"]: "User", CLASS["group"]: "Group"}
CREATE_EDGES = {"CreateChild", "CreateComputer", "CreateUser", "CreateGroup"}
# which edges are an attack path on which kind of object
USEFUL = {
    "user": CONTROL | {"AllExtendedRights", "ForceChangePassword", "WriteSPN", "AddKeyCredentialLink", "WriteScriptPath",
                       "WriteAltSecIdentities"},
    "computer": CONTROL | {"AllExtendedRights", "AddKeyCredentialLink", "WriteRBCD", "WriteAccountRestrictions", "WriteAltSecIdentities"},
    "group": CONTROL | {"AddMember", "AddSelf"},
    "domain": CONTROL | {"AllExtendedRights", "GetChanges", "GetChangesAll", "WriteGPLink"} | CREATE_EDGES,
    "ou": CONTROL | {"WriteGPLink"} | CREATE_EDGES,
    "gpo": CONTROL | {"WriteGPCFileSysPath"},
    "container": CONTROL | CREATE_EDGES,
    "gmsa": CONTROL | {"AllExtendedRights", "AddKeyCredentialLink"},
}
WHAT = {"GenericAll": "full control", "GenericWrite": "write every attribute", "WriteDacl": "rewrite the ACL (grant itself anything)",
        "WriteOwner": "take ownership (then rewrite the ACL)", "AllExtendedRights": "every extended right (password reset, LAPS read)",
        "ForceChangePassword": "reset the password without knowing it", "WriteSPN": "set an SPN (targeted Kerberoasting)",
        "AddKeyCredentialLink": "add a key credential (shadow credentials: log on as the account)",
        "WriteRBCD": "configure resource-based constrained delegation (impersonate anyone to it)",
        "WriteAccountRestrictions": "write msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD)", "AddMember": "add members",
        "AddSelf": "add itself", "WriteGPLink": "link a GPO (code on every computer / user below)",
        "WriteScriptPath": "set a logon script", "WriteAltSecIdentities": "map a certificate to the account (ESC14)",
        "WriteGPCFileSysPath": "redirect the GPO's files (code on every computer it applies to)", "DCSync": "replicate every password hash (DCSync)",
        "Owner": "own the object (implicit WriteDacl)", "ReadGMSAPassword": "read the gMSA password",
        "CreateChild": "create any object below it (computer accounts beyond MachineAccountQuota, users, groups)",
        "CreateComputer": "create computer accounts below it (no MachineAccountQuota limit; RBCD / relay footholds)",
        "CreateUser": "create user accounts below it", "CreateGroup": "create groups below it"}
UAC_SERVER_TRUST, UAC_PARTIAL_SECRETS = 0x2000, 0x4000000
GPLINK_RX = re.compile(r"cn=(\{[0-9a-f-]+\})", re.I)
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def kind_of(classes: list) -> str:
    c = [x.lower() for x in classes]
    if "domaindns" in c:
        return "domain"
    if "msds-groupmanagedserviceaccount" in c:
        return "gmsa"
    if "computer" in c:
        return "computer"
    if "user" in c:
        return "user"
    if "group" in c:
        return "group"
    if "organizationalunit" in c:
        return "ou"
    if "grouppolicycontainer" in c:
        return "gpo"
    return "container"


def ace_edges(a: SD.Ace, classes: list) -> list:
    """Attack-path edge names an allow ACE grants on an object of these classes."""
    if not a.allow or a.inherit_only:
        return []
    if a.inherited_object_type:
        guids = {CLASS.get(c.lower()) for c in classes}
        if a.inherited_object_type not in guids:
            return []
    m, ot, out = a.mask, a.object_type, []
    if m & SD.GENERIC_ALL or m & SD.FULL_CONTROL == SD.FULL_CONTROL:
        return ["GenericAll"]
    if m & SD.WRITE_DAC:
        out.append("WriteDacl")
    if m & SD.WRITE_OWNER:
        out.append("WriteOwner")
    if m & SD.GENERIC_WRITE or (m & SD.WRITE_PROP and not ot):
        out.append("GenericWrite")
    elif m & SD.WRITE_PROP and ot in WP_EDGES:
        out.append(WP_EDGES[ot])
    if m & SD.CREATE_CHILD and (not ot or ot in CREATABLE) and any(c.lower() in ("organizationalunit", "container", "domaindns")
                                                                   for c in classes):
        out.append("CreateChild" if not ot else "Create" + CREATABLE[ot])
    if m & SD.SELF and ot == "bf9679c0-0de6-11d0-a285-00aa003049e2":
        out.append("AddSelf")
    if m & SD.CONTROL_ACCESS:
        if not ot:
            out.append("AllExtendedRights")
        elif ot in CR_EDGES:
            out.append(CR_EDGES[ot])
    return out


class Audit:
    def __init__(self, host, c, d: ad.Domain, args) -> None:
        self.host, self.c, self.d, self.args = host, c, d, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.names: dict = {}
        self.tier0_sids: set = set()
        self.tier0_dns: set = set()
        self.token: set = set()

    # --- helpers --------------------------------------------------------------------------------------------------
    def resolve(self, sid: str) -> str:
        n = SD.sid_name(sid, self.d.sid, self.names)
        if n != sid or not sid.startswith("S-1-5-21-"):
            return n
        try:
            r = self.c.search(self.d.base, "(objectSid=%s)" % sid, ["sAMAccountName"], page_size=0)
            n = r[0].get("sAMAccountName") if r else sid
        except L.LDAPError:
            n = sid
        self.names[sid] = n
        return n

    def trusted(self, sid: str) -> bool:
        """Principals whose control is expected: built-in admins, DCs, tier-0 members, SELF, CREATOR OWNER."""
        return SD.is_privileged(sid, self.d.sid) or sid in self.tier0_sids

    def load_token(self) -> None:
        user = L.creds_from_args(self.args).user
        if not user:
            return
        try:
            r = self.c.search(self.d.base, "(sAMAccountName=%s)" % L.escape(user), ["objectSid"], page_size=0)
            if not r:
                return
            self.token = {L.sid_to_str(r[0].bytes("objectSid")), "S-1-1-0", "S-1-5-11"}
            t = self.c.search(r[0].dn, "(objectClass=*)", ["tokenGroups"], L.BASE, 0)
            for b in (t[0].raw("tokenGroups") if t else []):
                self.token.add(L.sid_to_str(b))
            if len(self.token) <= 3:  # no tokenGroups: Domain Users at least
                self.token.add(self.d.sid + "-513")
        except L.LDAPError as e:
            core.debug("tokenGroups: %s" % e)

    def load_tier0(self) -> None:
        for name in ad.PRIVILEGED:
            gdn = ad.group_dn(self.c, self.d, name)
            if not gdn:
                continue
            self.tier0_dns.add(gdn.lower())
            for e in ad.members(self.c, self.d, gdn, ["objectSid", "sAMAccountName"]):
                self.tier0_dns.add(e.dn.lower())
                sid = L.sid_to_str(e.bytes("objectSid"))
                if sid:
                    self.tier0_sids.add(sid)
                    self.names.setdefault(sid, e.get("sAMAccountName"))

    # --- main -----------------------------------------------------------------------------------------------------
    def run(self) -> None:
        self.load_token()
        self.load_tier0()
        attrs = ["nTSecurityDescriptor", "objectClass", "sAMAccountName", "objectSid", "adminCount", "primaryGroupID",
                 "userAccountControl", "gPLink", "displayName", "name", "msDS-GroupMSAMembership"]
        flt = "(|(objectClass=user)(objectClass=group)(objectClass=organizationalUnit)(objectClass=domainDNS)" \
              "(objectClass=groupPolicyContainer))"
        objs = self.c.search(self.d.base, flt, attrs, L.SUBTREE, 500, sd_flags=0x5)
        try:
            objs += self.c.search("CN=AdminSDHolder,CN=System," + self.d.base, "(objectClass=*)", attrs, L.BASE, 0, sd_flags=0x5)
        except L.LDAPError:
            pass
        for o in objs:
            sid = L.sid_to_str(o.bytes("objectSid")) if o.bytes("objectSid") else ""
            if sid and o.get("sAMAccountName"):
                self.names.setdefault(sid, o.get("sAMAccountName"))
        # GPOs linked to the domain or the Domain Controllers OU are tier 0; any link makes a GPO 'live'
        dc_ou = "OU=Domain Controllers," + self.d.base
        tier0_gpos, linked = set(), {}
        for o in objs:
            for g in GPLINK_RX.findall(o.get("gPLink")):
                linked.setdefault(g.lower(), []).append(o.dn)
                if o.dn.lower() in (self.d.base.lower(), dc_ou.lower()):
                    tier0_gpos.add(g.lower())
        edges, owners_computers = [], []
        n_sd = 0
        for o in objs:
            raw = o.bytes("nTSecurityDescriptor")
            if not raw:
                continue
            try:
                sd = SD.parse(raw)
            except (ValueError, IndexError, struct.error):
                continue
            n_sd += 1
            classes = o.all("objectClass")
            kind = kind_of(classes)
            if o.dn.lower().startswith("cn=adminsdholder,"):
                kind = "adminsdholder"
            osid = L.sid_to_str(o.bytes("objectSid")) if o.bytes("objectSid") else ""
            gpo_guid = (o.get("name") or "").lower() if kind == "gpo" else ""
            uac = o.int("userAccountControl")
            is_dc = kind == "computer" and (uac & (UAC_SERVER_TRUST | UAC_PARTIAL_SECRETS) or o.int("primaryGroupID") in (516, 521))
            tier0 = (kind in ("domain", "adminsdholder") or o.dn.lower() == dc_ou.lower() or is_dc or o.dn.lower() in self.tier0_dns
                     or (kind == "gpo" and gpo_guid in tier0_gpos) or (osid and (osid in self.tier0_sids or SD.is_privileged(osid, self.d.sid)))
                     or (o.int("adminCount") == 1 and kind in ("user", "group")))
            label = o.get("sAMAccountName") or o.get("displayName") or o.dn
            if kind == "gpo":
                label = "GPO %s %s" % (o.get("displayName") or "", gpo_guid.upper())
            target = {"dn": o.dn, "label": label, "kind": kind, "tier0": bool(tier0), "linked": linked.get(gpo_guid, []) if kind == "gpo" else []}
            # owner
            if sd.owner and not self.trusted(sd.owner) and sd.owner != osid:
                if tier0:
                    edges.append((sd.owner, "Owner", target, False))
                elif kind == "computer":
                    owners_computers.append((sd.owner, label))
            # DACL
            per_principal = {}
            useful = USEFUL["container" if kind == "adminsdholder" else kind]
            for a in sd.dacl or []:
                if self.trusted(a.sid) or a.sid == osid:
                    continue
                for e in ace_edges(a, classes):
                    if e in useful or (kind == "adminsdholder" and e in WP_EDGES.values()):
                        per_principal.setdefault(a.sid, {}).setdefault(e, a.inherited)
            for p, es in per_principal.items():
                if kind == "domain" and "GetChanges" in es and "GetChangesAll" in es:
                    edges.append((p, "DCSync", target, es["GetChangesAll"]))
                if kind == "domain" and ("GenericAll" in es or "AllExtendedRights" in es):
                    edges.append((p, "DCSync", target, es.get("GenericAll", es.get("AllExtendedRights"))))
                for e, inh in es.items():
                    if e in ("GetChanges", "GetChangesAll") or (kind == "domain" and e == "AllExtendedRights"):
                        continue
                    edges.append((p, e, target, inh))
            # gMSA readers
            if kind == "gmsa" and o.bytes("msDS-GroupMSAMembership"):
                try:
                    msd = SD.parse(o.bytes("msDS-GroupMSAMembership"))
                    for a in msd.dacl or []:
                        if a.allow and not self.trusted(a.sid):
                            edges.append((a.sid, "ReadGMSAPassword", target, False))
                except (ValueError, IndexError, struct.error):
                    pass
        if not n_sd:
            self.findings.append(core.Finding(self.host, 389, "acl-unreadable", "Security descriptors could not be read", "info",
                                              "The directory returned no nTSecurityDescriptor values for %s (the server may not honour "
                                              "the SD_FLAGS control for this account)." % L.creds_from_args(self.args).user, {},
                                              "Run with a normal domain account; owner and DACL are readable by Authenticated Users by default."))
            return
        self.report(edges, owners_computers, len(objs))

    def severity(self, who: str, edge: str, t: dict) -> str:
        broad = SD.is_broad(who)
        if t["kind"] in ("domain", "adminsdholder") or t["tier0"]:
            return "critical"
        if t["kind"] == "gpo":
            return "high" if t["linked"] or broad else "low"
        if edge == "ReadGMSAPassword":
            return "critical" if broad else "info"
        if broad:
            return "high"
        if t["kind"] == "ou" and edge in ("WriteGPLink", "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner"):
            return "medium"
        if edge in CREATE_EDGES and t["kind"] in ("ou", "container"):
            return "low"
        return "info"

    def report(self, edges, owners_computers, n_objs) -> None:
        groups = {}
        for who, edge, t, inherited in edges:
            sev = self.severity(who, edge, t)
            now = who in self.token
            if sev == "info" and not self.args.all_edges and not now:
                continue
            name = self.resolve(who)
            self.rows.append({"host": self.host, "domain": self.d.dns, "severity": sev, "principal": name, "principal_sid": who,
                              "right": edge, "target": t["label"], "target_dn": t["dn"], "target_type": t["kind"],
                              "tier0": t["tier0"], "inherited": bool(inherited), "usable_now": now})
            if t["kind"] == "domain" and edge == "DCSync":
                check = "acl-dcsync"
            elif t["kind"] == "domain":
                check = "acl-domain-control"
            elif t["kind"] == "adminsdholder":
                check = "acl-adminsdholder"
            elif edge == "ReadGMSAPassword":
                check = "acl-gmsa-readers"
            elif t["kind"] == "gpo":
                check = "acl-gpo-control"
            elif edge == "Owner":
                check = "acl-tier0-owner"
            elif t["tier0"]:
                check = "acl-tier0-control"
            elif edge == "WriteGPLink" or t["kind"] == "ou":
                check = "acl-ou-control"
            elif SD.is_broad(who):
                check = "acl-broad-control"
            else:
                check = "acl-delegated-control"
            if sev == "info" and not now:
                continue
            groups.setdefault((check, sev, who, edge), []).append((t, now))
        for (check, sev, who, edge), items in sorted(groups.items(), key=lambda kv: (SEV_ORDER[kv[0][1]], kv[0][0])):
            name = self.resolve(who)
            labels = sorted({t["label"] for t, _ in items})
            now = any(n for _, n in items)
            if sev == "info" and now:
                sev = "medium"  # the audit account can use it: worth a look even off tier 0
            what = WHAT.get(edge, edge)
            title = {"acl-dcsync": "%s can DCSync" % name,
                     "acl-domain-control": "%s has %s on the domain object" % (name, edge),
                     "acl-adminsdholder": "%s has %s on AdminSDHolder" % (name, edge),
                     "acl-gmsa-readers": "%s can read gMSA password(s)" % name,
                     "acl-gpo-control": "%s can modify %d GPO(s) (%s)" % (name, len(labels), edge),
                     "acl-tier0-owner": "%s owns %d tier-0 object(s)" % (name, len(labels)),
                     "acl-tier0-control": "%s has %s on %d tier-0 object(s)" % (name, edge, len(labels)),
                     "acl-ou-control": "%s has %s on %d OU(s)" % (name, edge, len(labels)),
                     "acl-broad-control": "%s (broad group) has %s on %d object(s)" % (name, edge, len(labels)),
                     "acl-delegated-control": "%s has %s on %d object(s)" % (name, edge, len(labels))}[check]
            if now:
                title += " — usable by the audit account"
            extra = ""
            if check == "acl-adminsdholder":
                extra = " SDProp copies AdminSDHolder's ACL onto every protected account and group within the hour, so this grants " \
                        "the same right over Domain Admins and every other protected object."
            elif check == "acl-gpo-control":
                links = sorted({l for t, _ in items for l in t["linked"]})
                extra = " Linked to: %s." % ("; ".join(links[:8]) if links else "nothing (not applied anywhere)")
            elif check == "acl-dcsync" and name.upper().startswith("MSOL_"):
                extra = " This looks like the Entra Connect (Azure AD Connect) sync account, which needs these rights: it is a " \
                        "tier-0 credential and its host a tier-0 server."
            detail = "%s (%s) can %s on: %s.%s%s" % (
                name, who, what, ", ".join(labels[:25]) + (" …" if len(labels) > 25 else ""), extra,
                " The account used for this audit is (or is in) this principal, so the path is usable right now." if now else "")
            fix = {"acl-dcsync": "Remove DS-Replication-Get-Changes(-All) from everyone but the domain controllers (and a documented sync account).",
                   "acl-gmsa-readers": "Limit msDS-GroupMSAMembership (PrincipalsAllowedToRetrieveManagedPassword) to the servers that run the service."}.get(
                check, "Remove the ACE (or the ownership) unless it is a documented delegation; tier-0 objects should be controlled by tier-0 "
                       "admins only.")
            self.findings.append(core.Finding(self.host, 389, check, title, sev, detail,
                                              {"principal": name, "sid": who, "right": edge, "targets": labels[:200], "usable_now": now}, fix))
        if owners_computers:
            byowner = {}
            for who, label in owners_computers:
                byowner.setdefault(who, []).append(label)
            total = sum(len(v) for v in byowner.values())
            top = sorted(byowner.items(), key=lambda kv: -len(kv[1]))[:10]
            self.findings.append(core.Finding(self.host, 389, "acl-computer-owners", "%d computer(s) owned by non-admin accounts" % total, "low",
                                              "Owners can rewrite the computer's ACL and so configure RBCD or shadow credentials on it. "
                                              "Usually the account that joined the machine: %s." % "; ".join(
                                                  "%s owns %d" % (self.resolve(w), len(v)) for w, v in top),
                                              {"owners": {self.resolve(w): v[:50] for w, v in byowner.items()}},
                                              "Transfer ownership to Domain Admins (or a join-service group) and use a dedicated join account."))
        self.rows.sort(key=lambda r: (SEV_ORDER[r["severity"]], r["principal"], r["target"]))
        if not self.rows:
            self.rows.append({"host": self.host, "domain": self.d.dns, "severity": "info", "principal": "-", "right": "-",
                              "target": "%d objects checked: no attack-path ACE outside the admins" % n_objs, "tier0": False,
                              "usable_now": False})


def audit(host: str, args):
    try:
        c, d = ad.open_domain(host, args)
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: %s" % (host, e))
        return None
    a = Audit(host, c, d, args)
    try:
        a.run()
    except L.LDAPError as e:
        core.debug("%s: %s" % (host, e))
    finally:
        c.close()
    return a.rows, a.findings


async def run(args) -> int:
    if not args.user:
        core.info("aclaudit: an account is needed (-u / -p or -H)", False)
        return 2
    targets = core.build_targets(args, services=("ldap", "kerberos"), ports=(389, 88))
    hosts = list(dict.fromkeys(t.host for t in targets))[:1]
    report = core.Report("aclaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), 2, args.rate, False, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if not any(res):
        core.info("aclaudit: could not bind to LDAP on %s — use --debug" % ", ".join(hosts), False)
        return 1
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("severity", "SEVERITY"), ("principal", "PRINCIPAL"), ("right", "RIGHT"), ("target", "TARGET"), ("target_type", "TYPE"),
           ("usable_now", "NOW")]


def parser():
    p = core.base_parser("aclaudit", "Active Directory ACL attack paths: DCSync, control of the domain / AdminSDHolder / tier-0 "
                         "objects, writable GPOs and gPLink, broad groups with control, non-admin owners, gMSA readers.",
                         __version__, epilog="examples:\n  aclaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                             "  aclaudit 10.0.0.10 -u alice -H <NT hash> -d CORP --all-edges -o acl.json")
    ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--all-edges", action="store_true", help="also list delegated control between ordinary (non-tier-0) objects")
    p.set_defaults(timeout=30.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
