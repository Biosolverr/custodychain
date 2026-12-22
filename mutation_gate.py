"""Mutation gate: every mutant of the contract must be killed by the test-suite.

Mutants are applied to a throw-away copy of the project, never to the real contract.
Usage: python3 mutation_gate.py [start [end]]   (index range, to run in batches)
       MUT_ONLY=price,tracker python3 mutation_gate.py   (only mutants whose name contains a substring)
"""
import pathlib, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent
ORIG = (ROOT / "contracts" / "custodychain.py").read_text()
MUTANTS = [
    # --- payout and accounting ---
    ("split ignored on UNKNOWN", "part, _rest = split_bps(leg_freight[j], DEADLOCK_SPLIT_BPS)", "part = leg_freight[j]"),
    ("no compensation", "comp = min(declared_value, d)", "comp = 0"),
    ("shipper remainder dust", 'add("S", freight_total - paid_sum)', 'add("S", max(0, freight_total - paid_sum - 1))'),
    ("dispute deposit never burnt", "        if outcome == OUT_UNKNOWN:\n            if initiator_key == \"S\":", "        if False:\n            if initiator_key == \"S\":"),
    ("receiver bond not returned", 'add("R", receiver_bond)', "pass"),
    ("deposit not zeroed on settle", "            route.legs[j].deposit = u256(0)\n", "            pass\n"),
    ("freight not released at OK", "self._freight_out(route, k, int(route.legs[k].freight_left), route.legs[k].carrier)", "pass"),
    ("excess deposit kept", "self._maybe_fund(route)\n        if value > need:\n            self._pay(sender, value - need)\n\n    @gl.public.write.payable\n    def commit_receiver", "self._maybe_fund(route)\n        if False:\n            self._pay(sender, value - need)\n\n    @gl.public.write.payable\n    def commit_receiver"),
    # --- attribution ---
    ("postcheck disabled", "    if token in candidates:\n        return token", "    if True:\n        return token"),
    ("SHIPPER always a candidate", "cands = damage_candidates(states, f, pu == CP_CLOSED_DAMAGE)", "cands = damage_candidates(states, f, True)"),
    ("pickup damage ignored", "if pu == CP_CLOSED_DAMAGE:  # only the pickup reported damage: it pre-existed", "if False:"),
    ("unresolved pickup ignored", "if pu == CP_CLOSED_UNCLEAR or pu == CP_CLOSED_VERDICT_FAILED:", "if False:"),
    ("abandoned leg not prioritised", "m = self._missed_leg(route)\n        if m >= 0:\n            self._finalize(route_id, route, OUT_LEG, m)\n            return\n\n        states", "m = -1\n        if m >= 0:\n            self._finalize(route_id, route, OUT_LEG, m)\n            return\n\n        states"),
    ("clean needs no clean pickup", "if first_problem(states) == -1 and self._pickup_state(route_id) == CP_CLOSED_OK:", "if first_problem(states) == -1:"),
    ("LLM text enters state", "desc = desc_from_entries(giver, taker)\n            if gc == \"DAMAGE\":\n                self._apply_cp(route, k, CP_CLOSED_DAMAGE, desc, False, 0)", "desc = verdict\n            if gc == \"DAMAGE\":\n                self._apply_cp(route, k, CP_CLOSED_DAMAGE, desc, False, 0)"),
    ("validator rubber-stamp", 'return leader_fn()["verdict"] == leader_result.calldata["verdict"]', "return True"),
    ("rounds off-by-one", "if rounds >= MAX_ROUNDS:", "if rounds > MAX_ROUNDS:"),
    ("force deadline off-by-one", "if now <= int(d.opened_at) + DISPUTE_DEADLINE:", "if now < int(d.opened_at) + DISPUTE_DEADLINE:"),
    ("settle gate open", "if int(route.state) != ROUTE_DELIVERED_CLEAN:", "if int(route.state) not in (ROUTE_DELIVERED_CLEAN, ROUTE_DELIVERED_DAMAGED):"),
    ("dispute window off-by-one", "if _now() > int(route.delivered_at) + DISPUTE_OPEN_WINDOW:", "if _now() >= int(route.delivered_at) + DISPUTE_OPEN_WINDOW:"),
    ("dispute deposit ignores freight", "freight_total * DISPUTE_FREIGHT_BPS // 10000,", "0,"),
    # --- checkpoints, ETA, ladder ---
    ("checkpoint order unchecked", "if k != n_cp and not retry:", "if False:"),
    ("ETA gate removed", "if now < int(leg.started_at) + int(leg.eta) + int(leg.extension):", "if False:"),
    ("disagreement ignored", "if gc != tc:\n                # both confirm", "if False:\n                # both confirm"),
    ("missed window off-by-one", "if _now() <= int(route.legs[k].handover_called_at) + CHECKPOINT_WINDOW:\n            raise gl.vm.UserError(\"window still open\")\n        self._abandon(route, k)", "if _now() < int(route.legs[k].handover_called_at) + CHECKPOINT_WINDOW:\n            raise gl.vm.UserError(\"window still open\")\n        self._abandon(route, k)"),
    ("overdue ignores the freight ladder", "if _now() <= self._deadline(route, k) + burn_period(int(lg.eta)):", "if _now() <= self._deadline(route, k):"),
    ("overdue off-by-one", "if _now() <= self._deadline(route, k) + burn_period(int(lg.eta)):", "if _now() < self._deadline(route, k) + burn_period(int(lg.eta)):"),
    ("lateness ignored", "leg.late_bps = u32(late_burn_bps(late, int(leg.eta)))", "leg.late_bps = u32(0)"),
    ("lateness burn kept by carrier", "self._freight_out(route, k, burn, route.shipper)  # compensation for the delay", "pass"),
    ("grace uncapped", "return min(max(eta * GRACE_BPS // 10000, GRACE_MIN), GRACE_MAX)", "return max(eta * GRACE_BPS // 10000, GRACE_MIN)"),
    ("burn period uncapped", "return min(eta, MAX_BURN_PERIOD)", "return eta"),
    # --- secrets and silence ---
    ("secret check always true", 'return hashlib.sha256(secret.encode("utf-8")).hexdigest() == committed_hash', "return True"),
    ("short secrets accepted", "if len(secret) < MIN_SECRET or len(secret) > MAX_SECRET or not is_hash(committed_hash):", "if not is_hash(committed_hash):"),
    ("reveal flags swapped", "raise gl.vm.UserError(\"wrong secret\")\n            cp.taker_proven = True", "raise gl.vm.UserError(\"wrong secret\")\n            cp.giver_proven = True"),
    ("silence punished without proof", "if bool(cp.taker_proven):\n                # the giver proved", "if True:\n                # the giver proved"),
    ("proof of silent giver ignored", "if bool(cp.giver_proven):\n                # the taker proved", "if False:\n                # the taker proved"),
    ("no silence penalty on freight", "self._freight_out(route, k, amount, payee)", "pass"),
    ("receiver bond not burnt", "self._burn_receiver_bond(route, giver)", "pass"),
    ("hash checks off on accept", "if not is_hash(hash_in) or not is_hash(hash_out) or hash_in == hash_out:", "if False:"),
    # --- pickup, receiver, roles ---
    ("anyone calls the pickup", "if sender != route.shipper and sender != route.legs[0].carrier:", "if False:"),
    ("unproven one-sided pickup starts transit", "self._finalize(route_id, route, OUT_REFUND, -1)  # nothing proven: nothing shipped", "self._pickup_by_claim(route, p, giver)"),
    # ('fund without the receiver' is no longer a mutant: the redundant guard was removed from the code, see FINDINGS.md F-001)
    ("receiver bond not enforced", 'if value < need:\n            raise gl.vm.UserError("receiver bond below required")', "if False:\n            raise gl.vm.UserError('x')"),
    ("shipper may carry", 'if sender == route.shipper or sender == route.receiver:\n            raise gl.vm.UserError("shipper/receiver cannot carry")', "if False:\n            raise gl.vm.UserError('x')"),
    # --- v4: no receipt no handover, deferred deposit, approvals, return, tracker ---
    ("deposit released at its own OK", "if k > 0 and int(route.checkpoints[k - 1].state) == CP_CLOSED_OK:\n                self._release_deposit(route, k - 1)", "self._release_deposit(route, k)"),
    ("previous deposit never released", "if k > 0 and int(route.checkpoints[k - 1].state) == CP_CLOSED_OK:\n                self._release_deposit(route, k - 1)", "pass"),
    ("previous deposit released even if not OK", "if k > 0 and int(route.checkpoints[k - 1].state) == CP_CLOSED_OK:", "if k > 0:"),
    ("unproven handover ends transit neutrally", "# NO RECEIPT, NO HANDOVER: the attempt is void, the giver is still the holder\n                self._void_attempt(route, k)", "self._apply_cp(route, k, CP_CLOSED_UNCLEAR, \"\", False, 0)\n                self._end_transit(route)"),
    ("void keeps the entries", "cp.entries_giver.clear()", "pass"),
    ("void keeps the leg in handover", "route.legs[k].state = u8(LEG_ACCEPTED)\n        route.legs[k].handover_called_at = u64(0)", "pass"),
    ("no retry after a void attempt", "retry = n_cp > 0 and k == n_cp - 1 and int(route.checkpoints[k].state) == CP_IDLE", "retry = False"),
    ("idle checkpoint hides the holder", "if last == CP_OPEN or last == CP_IDLE:", "if last == CP_OPEN:"),
    ("idle checkpoint counts as paid", "in (CP_CLOSED_OK, CP_CLOSED_DAMAGE, CP_CLOSED_UNCLEAR, CP_CLOSED_VERDICT_FAILED)", "!= CP_OPEN"),
    ("overdue blocked by an idle checkpoint", "if k < len(route.checkpoints) and int(route.checkpoints[k].state) != CP_IDLE:", "if k < len(route.checkpoints):"),
    ("deliver with an idle final checkpoint", "if states[n - 1] == CP_OPEN or states[n - 1] == CP_IDLE:", "if states[n - 1] == CP_OPEN:"),
    ("funded without approvals", "if int(route.legs[j].state) == LEG_OPEN or not bool(route.legs[j].approved_next):", "if int(route.legs[j].state) == LEG_OPEN:"),
    ("anyone approves", "if gl.message.sender_address != leg.carrier:", "if False:"),
    ("anyone returns the cargo", "if gl.message.sender_address != route.legs[k].carrier:\n            raise gl.vm.UserError(\"only the holder returns the cargo\")", "if False:\n            raise gl.vm.UserError('x')"),
    ("return secret unchecked", "if not secret_matches(secret, str(route.return_hash)):", "if False:"),
    ("return secret may equal pickup secret", "if not is_hash(shipper_hash) or not is_hash(return_hash) or shipper_hash == return_hash:", "if not is_hash(shipper_hash) or not is_hash(return_hash):"),
    ("anyone asks the tracker", "if gl.message.sender_address != self._giver(route, k):\n            raise gl.vm.UserError(\"only the giver asks the tracker\")", "if False:\n            raise gl.vm.UserError('x')"),
    ("tracker MOVED_ON ignored", "self._close_by_claim(route, k, giver)  # somebody took the cargo on: custody moved", "pass"),
    ("tracker HELD ignored", "self._void_attempt(route, k)  # the cargo never left: no handover", "pass"),
    ("tracker without the mode", "if int(route.fm_mode) & FM_TRACKER == 0:", "if False:"),
    ("tracker url unchecked", "if not url_allowed(tracker_url, domains):", "if False:"),
    ("price ceiling not enforced", 'if declared_value > price_cap:\n            raise gl.vm.UserError("declared value above the market ceiling")', "if False:\n            raise gl.vm.UserError('x')"),
    ("price ceiling off-by-one", "if declared_value > price_cap:", "if declared_value >= price_cap:"),
    # --- force majeure / oracle ---
    ("oracle allow-list bypass", "if not url_allowed(url, [str(d) for d in route.domains]):", "if False:"),
    ("extension reusable", "if bool(route.legs[k].ext_used):", "if False:"),
    ("extension fee not paid", "self._pay(route.shipper, fee)", "pass"),
    ("oracle bond not burnt", "self._pay(route.shipper, bond)\n            self._pay(sender, value - bond)\n        else:\n            self._pay(sender, value)\n\n    @gl.public.write.payable", "self._pay(sender, value)\n        else:\n            self._pay(sender, value)\n\n    @gl.public.write.payable"),
    ("holder may be anyone for extension", "if gl.message.sender_address != route.legs[k].carrier:\n            raise gl.vm.UserError(\"only the holder may extend\")", "if False:\n            raise gl.vm.UserError('x')"),
]

import os
_only = [x.strip().lower() for x in os.environ.get("MUT_ONLY", "").split(",") if x.strip()]
if _only:  # run only the mutants whose name contains one of the given substrings
    MUTANTS = [m for m in MUTANTS if any(x in m[0].lower() for x in _only)]
start = int(sys.argv[1]) if len(sys.argv) > 1 else 0
end = int(sys.argv[2]) if len(sys.argv) > 2 else len(MUTANTS)
work = pathlib.Path(tempfile.mkdtemp(prefix="mutwork_")) / "p"
shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "mutation_gate.py"))
target = work / "contracts" / "custodychain.py"
survived = []
for name, old, new in MUTANTS[start:end]:
    if ORIG.count(old) != 1:
        print("BAD MUTANT PATTERN:", name, ORIG.count(old)); sys.exit(2)
    target.write_text(ORIG.replace(old, new))
    r = subprocess.run([sys.executable, "-m", "pytest", "tests/direct", "-q", "-x", "-p", "no:cacheprovider"],
                       capture_output=True, text=True, cwd=work)
    killed = r.returncode != 0
    print(("KILLED   " if killed else "SURVIVED ") + name, flush=True)
    if not killed:
        survived.append(name)
shutil.rmtree(work.parent, ignore_errors=True)
print("\nbatch %d-%d survived: %s" % (start, end, survived or "none"))
sys.exit(1 if survived else 0)
