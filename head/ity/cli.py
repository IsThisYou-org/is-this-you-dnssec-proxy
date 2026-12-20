"""Operator commands for proxies, zones, keys, and rollovers."""

from __future__ import annotations

import argparse
import os
import sys
import time

from ity.errors import ItyError, TooEarly
from ity.keys import DEFAULT_ALGORITHM, decode_public, dnskey_rdata, ds_records, key_tag, require_algorithm
from ity.limits import DEFAULT_DS_TTL, DEFAULT_RRSIG_VALIDITY, DEFAULT_TTL_CAP
from ity.rrtypes import parse_type_list
from ity.store import Key, Store

_DEFAULT_DB = "/opt/data/ity.sqlite"


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    try:
        _dispatch(args)
    except TooEarly as exc:
        iso = _iso(exc.earliest)
        print(
            f"refusing {exc.command}: earliest safe time is {iso} ({exc.earliest}). "
            "Pass --force to run this step anyway.",
            file=sys.stderr,
        )
        return 2
    except ItyError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ity-admin")
    parser.add_argument("--db", default=os.environ.get("ITY_DB", _DEFAULT_DB))
    sub = parser.add_subparsers(dest="command", required=True)

    proxy = sub.add_parser("proxy")
    proxy_sub = proxy.add_subparsers(dest="action", required=True)
    add_p = proxy_sub.add_parser("add")
    add_p.add_argument("ip")
    add_p.add_argument("token")
    rm_p = proxy_sub.add_parser("remove")
    rm_p.add_argument("ip")
    proxy_sub.add_parser("list")
    zones_p = proxy_sub.add_parser("zones")
    zones_p.add_argument("ip")
    zones_p.add_argument("zone", nargs="*")
    zones_p.add_argument("--all", action="store_true", help="serve every zone")
    proxy_up = proxy_sub.add_parser("upstream")
    proxy_up_sub = proxy_up.add_subparsers(dest="upstream_action", required=True)
    add_pu = proxy_up_sub.add_parser("add")
    add_pu.add_argument("ip")
    add_pu.add_argument("address")
    add_pu.add_argument("port", nargs="?", type=int, default=53)
    add_pu.add_argument("--zone", help="override for this zone")
    rm_pu = proxy_up_sub.add_parser("remove")
    rm_pu.add_argument("ip")
    rm_pu.add_argument("address")
    rm_pu.add_argument("port", nargs="?", type=int, default=53)
    rm_pu.add_argument("--zone", help="override for this zone")
    clear_pu = proxy_up_sub.add_parser("clear")
    clear_pu.add_argument("ip")
    clear_pu.add_argument("--zone", help="override for this zone")
    local_copy = proxy_sub.add_parser("local-copy")
    local_copy.add_argument("ip")
    local_copy.add_argument("state", nargs="?", choices=("on", "off", "clear"))
    local_copy.add_argument("--zone", help="override for this zone")
    local_copy.add_argument("--clear", action="store_true", help="drop the per-zone override")
    proxy_tsig = proxy_sub.add_parser("tsig")
    proxy_tsig.add_argument("ip")
    proxy_tsig.add_argument("name", nargs="?", help="TSIG key name, or clear")
    proxy_tsig.add_argument("--zone", help="override for this zone")
    proxy_tsig.add_argument("--clear", action="store_true", help="remove the TSIG key")

    zone = sub.add_parser("zone")
    zone_sub = zone.add_subparsers(dest="action", required=True)
    add_z = zone_sub.add_parser("add")
    add_z.add_argument("name")
    add_z.add_argument("--rrsig-validity", type=int, default=DEFAULT_RRSIG_VALIDITY)
    add_z.add_argument("--ttl-cap", type=int, default=DEFAULT_TTL_CAP)
    add_z.add_argument("--ds-ttl", type=int, default=DEFAULT_DS_TTL)
    add_z.add_argument("--algorithm", type=int, default=DEFAULT_ALGORITHM, help="DNSSEC algorithm 13 or 14")
    tune = zone_sub.add_parser("tune")
    tune.add_argument("name")
    tune.add_argument("--rrsig-validity", type=int)
    tune.add_argument("--ttl-cap", type=int)
    tune.add_argument("--ds-ttl", type=int)
    tune.add_argument("--apex-types", help="comma-separated types at the apex, or empty")
    tune.add_argument("--below-apex-types", help="comma-separated types below the apex, or empty")
    tune.add_argument("--ttl-max", type=int)
    tune.add_argument("--ttl-min", type=int)
    tune.add_argument("--algorithm", type=int, help="DNSSEC algorithm 13 or 14, before keys exist")
    tune.add_argument("--clear-apex-types", action="store_true")
    tune.add_argument("--clear-below-apex-types", action="store_true")
    tune.add_argument("--clear-ttl-max", action="store_true")
    tune.add_argument("--clear-ttl-min", action="store_true")
    rm_z = zone_sub.add_parser("remove")
    rm_z.add_argument("name")
    zone_sub.add_parser("list")
    show = zone_sub.add_parser("show")
    show.add_argument("name")

    keys = sub.add_parser("keys")
    key_sub = keys.add_subparsers(dest="action", required=True)
    gen = key_sub.add_parser("generate")
    gen.add_argument("zone")
    listing = key_sub.add_parser("list")
    listing.add_argument("zone")

    defaults = sub.add_parser("defaults")
    defaults_sub = defaults.add_subparsers(dest="action", required=True)
    defaults_sub.add_parser("show")
    set_d = defaults_sub.add_parser("set")
    set_d.add_argument("--apex-types")
    set_d.add_argument("--below-apex-types")
    set_d.add_argument("--ttl-max", type=int)
    set_d.add_argument("--ttl-min", type=int)
    set_d.add_argument("--clear-apex-types", action="store_true")
    set_d.add_argument("--clear-below-apex-types", action="store_true")
    set_d.add_argument("--clear-ttl-max", action="store_true")
    set_d.add_argument("--clear-ttl-min", action="store_true")

    tsig = sub.add_parser("tsig")
    tsig_sub = tsig.add_subparsers(dest="action", required=True)
    add_t = tsig_sub.add_parser("add")
    add_t.add_argument("name")
    add_t.add_argument("algorithm")
    add_t.add_argument("secret")
    rm_t = tsig_sub.add_parser("remove")
    rm_t.add_argument("name")
    tsig_sub.add_parser("list")
    show_t = tsig_sub.add_parser("show")
    show_t.add_argument("name")

    ds = sub.add_parser("ds")
    ds.add_argument("zone")

    status = sub.add_parser("status")
    status.add_argument("zone")

    for name in ("zsk", "ksk"):
        node = sub.add_parser(name)
        node_sub = node.add_subparsers(dest="action", required=True)
        start = node_sub.add_parser("start")
        start.add_argument("zone")
        if name == "ksk":
            submitted = node_sub.add_parser("ds-submitted")
            submitted.add_argument("zone")
            submitted.add_argument("--force", action="store_true")
        switched = node_sub.add_parser("switch" if name == "zsk" else "finish")
        switched.add_argument("zone")
        switched.add_argument("--force", action="store_true")
        if name == "zsk":
            finish = node_sub.add_parser("finish")
            finish.add_argument("zone")
            finish.add_argument("--force", action="store_true")

    return parser


def _dispatch(args: argparse.Namespace) -> None:
    store = Store(args.db)
    command = args.command
    action = getattr(args, "action", None)
    if command == "proxy" and action == "add":
        store.add_proxy(args.ip, args.token)
        print(f"added proxy {args.ip}")
        print("bounce the head end container so it rewrites the nginx map")
    elif command == "proxy" and action == "remove":
        store.remove_proxy(args.ip)
        print(f"removed proxy {args.ip}")
        print("bounce the head end container so it rewrites the nginx map")
    elif command == "proxy" and action == "list":
        for proxy in store.list_proxies():
            print(f"{proxy.ip} token={proxy.token} created={_stamp(proxy.created)}")
            _print_proxy_upstream_line(store, proxy.ip)
    elif command == "proxy" and action == "zones":
        _proxy_zones(store, args)
    elif command == "proxy" and action == "upstream":
        _proxy_upstreams(store, args)
    elif command == "proxy" and action == "local-copy":
        _proxy_local_copy(store, args)
    elif command == "proxy" and action == "tsig":
        _proxy_tsig(store, args)
    elif command == "tsig" and action == "add":
        name = store.add_tsig_key(args.name, args.algorithm, args.secret)
        print(f"added tsig {name}")
    elif command == "tsig" and action == "remove":
        store.remove_tsig_key(args.name)
        print(f"removed tsig {args.name}")
    elif command == "tsig" and action == "list":
        keys = store.list_tsig_keys()
        if not keys:
            print("(none)")
        for key in keys:
            print(f"{key.name} algorithm={key.algorithm} secret={key.secret}")
    elif command == "tsig" and action == "show":
        key = store.get_tsig_key(args.name)
        print(f"name: {key.name}")
        print(f"algorithm: {key.algorithm}")
        print(f"secret: {key.secret}")
    elif command == "zone" and action == "add":
        name = store.add_zone(args.name, args.rrsig_validity, args.ttl_cap, args.ds_ttl, args.algorithm)
        print(f"added zone {name}")
    elif command == "zone" and action == "tune":
        if not _tune_requested(args):
            raise ItyError("zone tune needs at least one change")
        store.tune_zone(
            args.name,
            args.rrsig_validity,
            args.ttl_cap,
            args.ds_ttl,
            apex_types=None if args.apex_types is None else parse_type_list(args.apex_types),
            below_apex_types=None if args.below_apex_types is None else parse_type_list(args.below_apex_types),
            ttl_max=args.ttl_max,
            ttl_min=args.ttl_min,
            clear_apex_types=args.clear_apex_types,
            clear_below_apex_types=args.clear_below_apex_types,
            clear_ttl_max=args.clear_ttl_max,
            clear_ttl_min=args.clear_ttl_min,
            algorithm=args.algorithm,
        )
        print(f"updated {store.get_zone(args.name).name}")
    elif command == "defaults" and action == "show":
        print(_format_defaults(store), end="")
    elif command == "defaults" and action == "set":
        if not _tune_requested(args):
            raise ItyError("defaults set needs at least one change")
        store.set_defaults(
            apex_types=None if args.apex_types is None else parse_type_list(args.apex_types),
            below_apex_types=None if args.below_apex_types is None else parse_type_list(args.below_apex_types),
            ttl_max=args.ttl_max,
            ttl_min=args.ttl_min,
            clear_apex_types=args.clear_apex_types,
            clear_below_apex_types=args.clear_below_apex_types,
            clear_ttl_max=args.clear_ttl_max,
            clear_ttl_min=args.clear_ttl_min,
        )
        print(_format_defaults(store), end="")
    elif command == "zone" and action == "remove":
        store.remove_zone(args.name)
        print(f"removed zone {args.name}")
    elif command == "zone" and action == "list":
        for zone in store.list_zones():
            print(f"{zone.name} algorithm={zone.algorithm} rrsig_validity={zone.rrsig_validity} "
                  f"ttl_cap={zone.ttl_cap} ds_ttl={zone.ds_ttl}")
    elif command == "zone" and action == "show":
        _print_show(store, args.name)
    elif command == "keys" and action == "generate":
        store.generate_keys(args.zone)
        print(f"generated KSK and ZSK for {store.get_zone(args.zone).name}")
    elif command == "keys" and action == "list":
        _print_keys(store, args.zone)
    elif command == "ds":
        print(_format_ds(store, args.zone), end="")
    elif command == "status":
        print(_format_status(store, args.zone), end="")
        _print_resolution(store, args.zone)
    elif command == "zsk" and action == "start":
        store.zsk_start(args.zone)
        print("published a new inactive ZSK")
    elif command == "zsk" and action == "switch":
        store.zsk_switch(args.zone, force=args.force)
        print("ZSK signing switched to the new key")
    elif command == "zsk" and action == "finish":
        store.zsk_finish(args.zone, force=args.force)
        print("removed the previous ZSK")
    elif command == "ksk" and action == "start":
        store.ksk_start(args.zone)
        print("new KSK is signing the DNSKEY RRset alongside the previous KSK")
    elif command == "ksk" and action == "ds-submitted":
        store.ksk_ds_submitted(args.zone, force=args.force)
        print("recorded that the new DS records are at the parent")
    elif command == "ksk" and action == "finish":
        store.ksk_finish(args.zone, force=args.force)
        print("removed the previous KSK; remove its DS records from the parent")
    else:
        raise ItyError("unknown command")


def _print_show(store: Store, name: str) -> None:
    zone = store.get_zone(name)
    print(f"zone: {zone.name}")
    print(f"algorithm: {zone.algorithm}")
    print(f"rrsig_validity: {zone.rrsig_validity}")
    print(f"ttl_cap: {zone.ttl_cap}")
    print(f"ds_ttl: {zone.ds_ttl}")
    print(f"apex_types: {_shown_types(zone.apex_types)}")
    print(f"below_apex_types: {_shown_types(zone.below_apex_types)}")
    print(f"ttl_max: {_shown_ttl(zone.ttl_max)}")
    print(f"ttl_min: {_shown_ttl(zone.ttl_min)}")
    _print_resolution(store, name)
    _print_keys(store, name)
    print(_format_status(store, name), end="")
    print(_format_ds(store, name), end="")


def _print_keys(store: Store, name: str) -> None:
    now = int(store.now())
    print("keys:")
    keys = store.list_keys(name)
    if not keys:
        print("  (none)")
        return
    algorithm = store.get_zone(name).algorithm
    for key in keys:
        active = "yes" if key.active else "no"
        age = max(0, now - key.created)
        print(f"  id={key.id} role={key.role} flags={key.flags} active={active} age={age}s")
        print(f"    created={_stamp(key.created)} published={_stamp(key.published)}")
        print(f"    activated={_stamp(key.activated)} retired={_stamp(key.retired)} removed={_stamp(key.removed)}")
        if key.role == "ksk":
            print(f"    ds_at_parent={_stamp(key.ds_at_parent)}")
            public = decode_public(key.public_b64, algorithm)
            tag = key_tag(dnskey_rdata(key.flags, public, algorithm))
            print(f"    keytag={tag}")


def _format_status(store: Store, name: str) -> str:
    zone = store.get_zone(name)
    status = store.zone_status(name)
    now = int(store.now())
    lines = [f"zone: {zone.name}"]
    for label, step in (("ZSK", status.zsk), ("KSK", status.ksk)):
        lines.append(f"{label}: {step.phase}")
        lines.append(f"  current: {step.summary}")
        lines.append(f"  next: {step.next_command or 'none'}")
        if step.earliest is None:
            lines.append("  earliest: now")
            lines.append("  ready: yes" if step.next_command else "  ready: no")
        else:
            ready = "yes" if now >= step.earliest else "no"
            lines.append(f"  earliest: {_iso(step.earliest)} ({step.earliest})")
            lines.append(f"  ready: {ready}")
    return "\n".join(lines) + "\n"


def _format_ds(store: Store, name: str) -> str:
    zone = store.get_zone(name)
    keys = [
        key for key in store.list_keys(name) if key.role == "ksk" and key.removed is None and key.published is not None
    ]
    if not keys:
        return f"{zone.name} has no published KSK\n"
    ordered = sorted(keys, key=lambda key: (key.created, key.id))
    algorithm = require_algorithm(zone.algorithm)
    digest_list = ", ".join(f"{digest.number} {digest.name}" for digest in algorithm.digests)
    lines = [f"; DNSSEC algorithm {algorithm.number}, DS digests {digest_list}"]
    for key in ordered:
        note = _ds_note(key, ordered)
        public = decode_public(key.public_b64, algorithm.number)
        for record in ds_records(zone.name, key.flags, public, algorithm.number):
            lines.append(f"{zone.name} IN DS {record.key_tag} {algorithm.number} "
                         f"{record.digest_type} {record.digest}{note}")
    status = store.zone_status(name).ksk
    if status.phase == "double-sign":
        lines.append(
            "add the new DS records at the parent and keep the previous DS records, then run: ksk ds-submitted")
    elif status.phase == "ds-submitted":
        lines.append("after the parent DS TTL, run: ksk finish, then remove the previous DS records")
    return "\n".join(lines) + "\n"


def _ds_note(key: Key, ordered: list[Key]) -> str:
    if len(ordered) < 2:
        return ""
    if key.id == ordered[-1].id and key.ds_at_parent is None:
        return "  ; new KSK, add these DS records at the parent and keep the previous DS records"
    if key.id == ordered[-1].id:
        return "  ; new KSK, DS records submitted at the parent"
    return "  ; previous KSK, keep these DS records until the key is removed"


def _format_upstream_list(upstreams) -> str:
    if not upstreams:
        return "(none)"
    return ", ".join(f"{item.address}:{item.port}" for item in upstreams)


def _proxy_upstreams(store: Store, args: argparse.Namespace) -> None:
    if args.upstream_action == "add" and args.zone:
        store.add_proxy_zone_upstream(args.ip, args.zone, args.address, args.port)
    elif args.upstream_action == "add":
        store.add_proxy_upstream(args.ip, args.address, args.port)
    elif args.upstream_action == "remove" and args.zone:
        store.remove_proxy_zone_upstream(args.ip, args.zone, args.address, args.port)
    elif args.upstream_action == "remove":
        store.remove_proxy_upstream(args.ip, args.address, args.port)
    elif args.upstream_action == "clear" and args.zone:
        store.clear_proxy_zone_upstreams(args.ip, args.zone)
    elif args.upstream_action == "clear":
        store.clear_proxy_upstreams(args.ip)
    else:
        raise ItyError("unknown command")
    _print_proxy_upstreams(store, args.ip)


def _print_proxy_upstreams(store: Store, ip: str) -> None:
    print(f"{ip} default upstreams: {_format_upstream_list(store.list_proxy_upstreams(ip))}")
    for zone, upstreams in store.list_proxy_zone_upstreams(ip).items():
        print(f"  {zone}: {_format_upstream_list(upstreams)}")
    proxy = store.proxy_by_ip(ip)
    local = "on" if proxy is not None and proxy.local_copy else "off"
    print(f"  local_copy: {local}")
    tsig = proxy.tsig_name if proxy is not None and proxy.tsig_name else "(none)"
    print(f"  tsig: {tsig}")
    for zone, enabled in store.list_proxy_zone_local_copy(ip).items():
        print(f"  {zone} local_copy: {'on' if enabled else 'off'}")
    for zone, name in store.list_proxy_zone_tsig(ip).items():
        print(f"  {zone} tsig: {name}")
    _print_proxy_gaps(store, ip)


def _print_proxy_upstream_line(store: Store, ip: str) -> None:
    print(f"  default upstreams: {_format_upstream_list(store.list_proxy_upstreams(ip))}")
    for zone, upstreams in store.list_proxy_zone_upstreams(ip).items():
        print(f"  {zone}: {_format_upstream_list(upstreams)}")
    proxy = store.proxy_by_ip(ip)
    local = "on" if proxy is not None and proxy.local_copy else "off"
    print(f"  local_copy: {local}")
    tsig = proxy.tsig_name if proxy is not None and proxy.tsig_name else "(none)"
    print(f"  tsig: {tsig}")
    for zone, enabled in store.list_proxy_zone_local_copy(ip).items():
        print(f"  {zone} local_copy: {'on' if enabled else 'off'}")
    for zone, name in store.list_proxy_zone_tsig(ip).items():
        print(f"  {zone} tsig: {name}")
    _print_proxy_gaps(store, ip)


def _format_copy_bits(local_copy: bool, tsig_name: str | None) -> str:
    bits = []
    if local_copy:
        bits.append("local_copy")
    if tsig_name:
        bits.append(f"tsig {tsig_name}")
    if not bits:
        return ""
    return " (" + ", ".join(bits) + ")"


def _proxy_local_copy(store: Store, args: argparse.Namespace) -> None:
    clearing = args.clear or args.state == "clear"
    if clearing and args.state not in (None, "clear"):
        raise ItyError("local_copy cannot set and clear together")
    if clearing:
        if not args.zone:
            raise ItyError("local_copy clear needs --zone")
        store.clear_proxy_zone_local_copy(args.ip, args.zone)
    elif args.state in ("on", "off"):
        enabled = args.state == "on"
        if args.zone:
            store.set_proxy_zone_local_copy(args.ip, args.zone, enabled)
        else:
            store.set_proxy_local_copy(args.ip, enabled)
    else:
        raise ItyError("local_copy needs on, off, or clear")
    _print_proxy_upstreams(store, args.ip)


def _proxy_tsig(store: Store, args: argparse.Namespace) -> None:
    clearing = args.clear or args.name == "clear"
    if clearing and args.name not in (None, "clear"):
        raise ItyError("tsig cannot set and clear together")
    if clearing:
        if args.zone:
            store.clear_proxy_zone_tsig(args.ip, args.zone)
        else:
            store.clear_proxy_tsig(args.ip)
    elif args.name:
        if args.zone:
            store.set_proxy_zone_tsig(args.ip, args.zone, args.name)
        else:
            store.set_proxy_tsig(args.ip, args.name)
    else:
        raise ItyError("tsig needs a key name or clear")
    _print_proxy_upstreams(store, args.ip)


def _print_resolution(store: Store, zone: str) -> None:
    rows = [item for item in store.zone_resolution(zone) if item.serveable]
    if not rows:
        return
    print("served:")
    for item in rows:
        extra = _format_copy_bits(item.local_copy, item.tsig_name)
        if item.upstreams:
            print(f"  {item.proxy_ip}: {_format_upstream_list(item.upstreams)}{extra}")
        else:
            print(f"  {item.proxy_ip}: no upstreams{extra}")


def _print_proxy_gaps(store: Store, ip: str) -> None:
    for zone in store.list_zones():
        for item in store.zone_resolution(zone.name):
            if item.proxy_ip == ip and item.serveable and not item.upstreams:
                print(f"  {zone.name}: no upstreams")


def _proxy_zones(store: Store, args: argparse.Namespace) -> None:
    if args.all and args.zone:
        raise ItyError("pass zone names or --all, not both")
    if args.all:
        store.set_proxy_zones(args.ip, [])
        print(f"{args.ip} serves every zone")
        return
    if args.zone:
        store.set_proxy_zones(args.ip, args.zone)
    names = store.proxy_zones(args.ip)
    if names is None:
        print(f"{args.ip} serves every zone")
    else:
        print(f"{args.ip} serves {', '.join(names)}")


def _tune_requested(args: argparse.Namespace) -> bool:
    return any((
        getattr(args, "rrsig_validity", None) is not None,
        getattr(args, "ttl_cap", None) is not None,
        getattr(args, "ds_ttl", None) is not None,
        args.apex_types is not None,
        args.below_apex_types is not None,
        args.ttl_max is not None,
        args.ttl_min is not None,
        getattr(args, "algorithm", None) is not None,
        args.clear_apex_types,
        args.clear_below_apex_types,
        args.clear_ttl_max,
        args.clear_ttl_min,
    ))


def _format_defaults(store: Store) -> str:
    current = store.show_defaults()
    lines = [
        f"apex_types: {_shown_types(current['apex_types'])}",
        f"below_apex_types: {_shown_types(current['below_apex_types'])}",
        f"ttl_max: {_shown_ttl(current['ttl_max'])}",
        f"ttl_min: {_shown_ttl(current['ttl_min'])}",
    ]
    return "\n".join(lines) + "\n"


def _shown_types(stored: str | None) -> str:
    if stored is None:
        return "inherit"
    if stored == "":
        return "(none)"
    return stored


def _shown_ttl(value: int | None) -> str:
    if value is None:
        return "inherit"
    return str(value)


def _stamp(value: int | None) -> str:
    if value is None:
        return "-"
    return f"{value} ({_iso(value)})"


def _iso(value: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(value))


if __name__ == "__main__":
    sys.exit(main())
