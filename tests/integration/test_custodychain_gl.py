"""
CustodyChain - GL tests (integration, run against a real GenLayer network).

    # LLM-free part (deploy, funding, pickup, secrets, return): no provider keys needed
    gltest tests/integration -v -s -m "not llm"

    # everything, incl. real consensus on free-text judgments: validators need an LLM provider
    gltest tests/integration -v -s

    # other network
    gltest tests/integration -v -s --network studionet

A network must be listening on http://127.0.0.1:4000/api (GenLayer Studio or `glsim`).
Amounts are tiny wei values, a fresh contract is deployed per test, nothing waits for real time.
"""
import hashlib
import inspect
import uuid

import pytest
from gltest import get_accounts, get_contract_factory, get_gl_client
from gltest.contracts.contract_factory import ContractFactory
from gltest.assertions import tx_execution_failed, tx_execution_succeeded

ETA = 6 * 3600  # MIN_ETA of the contract
FREIGHT = (100, 100)
DECLARED = 1000
WAIT_MS = 4000
WAIT_RETRIES = 60
LLM_WAIT_MS = 10000
LLM_WAIT_RETRIES = 60

# state / outcome mirrors of the contract
CREATED, FUNDED, IN_TRANSIT, CLEAN, DAMAGED, ATTRIBUTION, SETTLED = range(7)
CP_OPEN, CP_OK, CP_DAMAGE, CP_UNCLEAR, CP_VFAILED, CP_IDLE = range(6)
OUT_OPEN, OUT_LEG, OUT_SHIPPER, OUT_UNKNOWN, OUT_WAIVED, OUT_REFUND, OUT_RETURNED = range(7)


_FEES = {}


def fee_kwargs() -> dict:
    """
    Networks with the fee model (studionet with genlayer-py >= 0.19) reject transactions that carry no
    fee distribution (`FeesDistributionMissing`). Estimate it once and pass it along. With older libraries
    or networks without a fee policy this returns {} and nothing changes.
    """
    if "v" not in _FEES and "fees" not in inspect.signature(ContractFactory.deploy).parameters:
        _FEES["v"] = {}  # this genlayer-test knows nothing about fees
    if "v" not in _FEES:
        try:
            _FEES["v"] = {"fees": get_gl_client().estimate_transaction_fees()}
        except Exception:
            _FEES["v"] = {}
    return dict(_FEES["v"])


def sha(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def addr(account) -> str:
    return account.address  # addresses travel as hex strings in this contract's ABI


@pytest.fixture(scope="module")
def actors():
    accounts = get_accounts()
    assert len(accounts) >= 5, "the network config must provide at least 5 accounts"
    client = get_gl_client()
    for a in accounts[:5]:
        try:
            client.fund_account(a.address, 10**18)  # localnet / GLSim only
        except Exception:  # hosted networks: accounts must already hold funds
            pass
    names = ("shipper", "c0", "c1", "receiver", "outsider")
    return dict(zip(names, accounts[:5]))


class Chain:
    """One freshly deployed CustodyChain plus the secrets of one route."""

    def __init__(self, actors):
        self.a = actors
        self.contract = get_contract_factory("CustodyChain").deploy(
            args=[], account=actors["shipper"], **fee_kwargs()
        )
        self.rid = "route-0"
        run = uuid.uuid4().hex
        self.secrets = {
            role: "secret-%s-%s" % (role, run)
            for role in ("S", "RET", "in0", "out0", "in1", "out1", "R")
        }

    # ---- plumbing ----
    def tx(self, who, method, *args, value=0, llm=False, ok=True):
        c = self.contract.connect(self.a[who])
        try:
            receipt = getattr(c, method)(args=list(args)).transact(
                value=value,
                wait_interval=LLM_WAIT_MS if llm else WAIT_MS,
                wait_retries=LLM_WAIT_RETRIES if llm else WAIT_RETRIES,
                **fee_kwargs(),
            )
        except Exception:
            assert not ok, "%s raised unexpectedly" % method
            return None
        if ok:
            assert tx_execution_succeeded(receipt), (method, receipt)
        else:
            assert tx_execution_failed(receipt), "%s should have reverted" % method
        return receipt

    def call(self, method, *args):
        return getattr(self.contract, method)(args=list(args)).call()

    def info(self):
        return self.call("route_info", self.rid)

    def chain(self):
        return self.call("checkpoint_chain", self.rid)

    # ---- scenario steps ----
    def create(self, freight=FREIGHT, declared=DECLARED, cap=None):
        return self.tx(
            "shipper", "create_route",
            addr(self.a["receiver"]), list(freight), declared, declared if cap is None else cap,
            [], [ETA] * len(freight), 0, [], "", sha(self.secrets["S"]), sha(self.secrets["RET"]),
            "GL test cargo", value=sum(freight),
        )

    def fund(self):
        self.create()
        need = self.call("required_deposits", self.rid)
        self.tx("c0", "accept_leg", self.rid, 0, sha(self.secrets["in0"]), sha(self.secrets["out0"]), value=need["carrier"])
        self.tx("c1", "accept_leg", self.rid, 1, sha(self.secrets["in1"]), sha(self.secrets["out1"]), value=need["carrier"])
        self.tx("receiver", "commit_receiver", self.rid, sha(self.secrets["R"]), value=need["dispute"])
        self.tx("c0", "approve_next", self.rid, 0)
        self.tx("c1", "approve_next", self.rid, 1)
        return need

    def pickup(self, shipper_claim, carrier_claim, llm=False):
        self.tx("c0", "call_pickup", self.rid)
        self.tx("shipper", "submit_pickup_entry", self.rid, shipper_claim, "loaded and sealed, no visible damage", "")
        self.tx("c0", "submit_pickup_entry", self.rid, carrier_claim, "received and sealed, no visible damage", "")
        self.tx("outsider", "close_pickup", self.rid, llm=llm)

    def handover(self, k, giver, taker, giver_claim, taker_claim):
        self.tx(giver, "call_handover", self.rid, k)
        self.tx(giver, "submit_checkpoint_entry", self.rid, k, giver_claim, "handed over, packaging intact", "")
        self.tx(taker, "submit_checkpoint_entry", self.rid, k, taker_claim, "received, packaging intact", "")
        self.tx("outsider", "close_checkpoint", self.rid, k, llm=True)


@pytest.fixture
def chain(actors):
    return Chain(actors)


# =========================================================================== #
# LLM-free tests
# =========================================================================== #
def test_gl_deploy_and_empty_totals(chain):
    assert chain.call("totals") == {"escrowed_freight": 0, "deposits_total": 0}


def test_gl_create_route_rejects_bad_input(chain):
    sh, rt = sha(chain.secrets["S"]), sha(chain.secrets["RET"])
    base = [addr(chain.a["receiver"]), list(FREIGHT), DECLARED, DECLARED, [], [ETA, ETA], 0, [], "", sh, rt, "m"]
    chain.tx("shipper", "create_route", *base, value=sum(FREIGHT) - 1, ok=False)  # value != freight
    over = list(base)
    over[2] = DECLARED + 1
    chain.tx("shipper", "create_route", *over, value=sum(FREIGHT), ok=False)  # above the market ceiling
    bad_hash = list(base)
    bad_hash[9] = "not-a-hash"
    chain.tx("shipper", "create_route", *bad_hash, value=sum(FREIGHT), ok=False)
    short_eta = list(base)
    short_eta[5] = [60, ETA]
    chain.tx("shipper", "create_route", *short_eta, value=sum(FREIGHT), ok=False)
    assert chain.call("totals") == {"escrowed_freight": 0, "deposits_total": 0}  # nothing leaked in


def test_gl_funding_needs_every_step(chain):
    chain.create()
    rid = chain.rid  # the first route of a fresh contract
    info = chain.info()
    assert (info["state"], info["declared_value"], info["price_cap"]) == (CREATED, DECLARED, DECLARED)
    need = chain.call("required_deposits", rid)
    assert chain.call("totals")["escrowed_freight"] == sum(FREIGHT)
    chain.tx("c0", "accept_leg", rid, 0, sha(chain.secrets["in0"]), sha(chain.secrets["out0"]), value=need["carrier"] - 1, ok=False)
    chain.tx("c0", "accept_leg", rid, 0, sha(chain.secrets["in0"]), sha(chain.secrets["out0"]), value=need["carrier"])
    chain.tx("c1", "accept_leg", rid, 1, sha(chain.secrets["in1"]), sha(chain.secrets["out1"]), value=need["carrier"])
    chain.tx("receiver", "commit_receiver", rid, sha(chain.secrets["R"]), value=need["dispute"])
    assert chain.info()["state"] == CREATED  # nobody has approved the next party yet
    chain.tx("outsider", "approve_next", rid, 0, ok=False)
    chain.tx("c0", "approve_next", rid, 0)
    assert chain.info()["state"] == CREATED
    chain.tx("c1", "approve_next", rid, 1)
    assert chain.info()["state"] == FUNDED
    assert chain.call("totals") == {
        "escrowed_freight": sum(FREIGHT),
        "deposits_total": 2 * need["carrier"] + need["dispute"],
    }


def test_gl_pickup_disagreement_starts_transit_without_llm(chain):
    chain.fund()
    chain.pickup("OK", "DAMAGE")  # the claims differ: the contract decides without any LLM
    assert chain.call("pickup_info", chain.rid)["state"] == CP_UNCLEAR
    assert chain.info()["state"] == IN_TRANSIT
    assert chain.info()["legs"][0]["started_at"] > 0


def test_gl_only_the_first_carrier_and_shipper_touch_the_pickup(chain):
    chain.fund()
    chain.tx("outsider", "call_pickup", chain.rid, ok=False)
    chain.tx("c1", "call_pickup", chain.rid, ok=False)
    chain.tx("c0", "call_pickup", chain.rid)
    chain.tx("outsider", "submit_pickup_entry", chain.rid, "OK", "x", "", ok=False)


def test_gl_secrets_prove_presence(chain):
    chain.fund()
    chain.pickup("OK", "DAMAGE")
    chain.tx("c0", "call_handover", chain.rid, 0)
    chain.tx("c0", "reveal_secret", chain.rid, 0, "guess-guess-guess-guess", ok=False)
    chain.tx("c0", "reveal_secret", chain.rid, 0, chain.secrets["out0"], ok=False)  # own secret proves nothing
    chain.tx("c0", "reveal_secret", chain.rid, 0, chain.secrets["in1"])  # the taker's secret: it was there
    chain.tx("c1", "reveal_secret", chain.rid, 0, chain.secrets["out0"])  # and the giver's secret
    cp = chain.chain()[0]
    assert (cp["taker_proven"], cp["giver_proven"]) == (True, True)


def test_gl_return_cargo_with_the_shippers_secret(chain):
    chain.fund()
    chain.pickup("OK", "DAMAGE")
    chain.tx("c1", "return_cargo", chain.rid, chain.secrets["RET"], ok=False)  # not the holder
    chain.tx("c0", "return_cargo", chain.rid, "guess-guess-guess-guess", ok=False)
    chain.tx("c0", "return_cargo", chain.rid, chain.secrets["RET"])
    info = chain.info()
    assert (info["state"], info["outcome"]) == (SETTLED, OUT_RETURNED)
    assert chain.call("totals") == {"escrowed_freight": 0, "deposits_total": 0}  # everything was paid out


# =========================================================================== #
# tests that need validators with a real LLM (consensus on free-text judgments)
# =========================================================================== #
@pytest.mark.llm
def test_gl_clean_route_end_to_end(chain):
    chain.fund()
    chain.pickup("OK", "OK", llm=True)
    assert chain.call("pickup_info", chain.rid)["state"] == CP_OK
    chain.handover(0, "c0", "c1", "OK", "OK")
    chain.handover(1, "c1", "receiver", "OK", "OK")
    assert [c["state"] for c in chain.chain()] == [CP_OK, CP_OK]
    chain.tx("outsider", "deliver", chain.rid)
    assert chain.info()["state"] == CLEAN
    chain.tx("outsider", "settle", chain.rid)
    info = chain.info()
    assert info["state"] == SETTLED
    assert chain.call("totals") == {"escrowed_freight": 0, "deposits_total": 0}


@pytest.mark.llm
def test_gl_damage_dispute_blames_the_leg_deterministically(chain):
    chain.fund()
    chain.pickup("OK", "OK", llm=True)
    # both sides report the damage: the contract forces DAMAGE whatever the model says
    chain.handover(0, "c0", "c1", "DAMAGE", "DAMAGE")
    chain.handover(1, "c1", "receiver", "OK", "OK")
    assert chain.chain()[0]["state"] == CP_DAMAGE
    chain.tx("outsider", "deliver", chain.rid)
    assert chain.info()["state"] == DAMAGED
    need = chain.call("required_deposits", chain.rid)
    chain.tx("shipper", "open_dispute", chain.rid, value=need["dispute"])
    chain.tx("outsider", "decide_attribution", chain.rid)  # one candidate: no consensus needed
    info = chain.info()
    assert (info["state"], info["outcome"], info["liable_leg"]) == (SETTLED, OUT_LEG, 0)
    assert chain.call("totals") == {"escrowed_freight": 0, "deposits_total": 0}
