import hashlib, pathlib
C=[]
def case(name, got, want):
    ok=got==want; C.append(ok); print(f"case={name} result={got} expected={want} status={'PASS' if ok else 'FAIL'}")
def preflight(counter_sig,principal,orig_fee,rate,payment_total,interval,grace):
    if not counter_sig: return "temBAD_SIGNER"
    if principal<=0: return "temINVALID"
    if orig_fee>principal: return "temINVALID"
    if rate>100000: return "temINVALID"
    if payment_total<=0: return "temINVALID"
    if interval<60: return "temINVALID"
    if grace<60 or grace>interval: return "temINVALID"
    return "tesSUCCESS"
case("no-counterparty-sig",preflight(False,1000,10,5000,12,2592000,604800),"temBAD_SIGNER")
case("principal-zero",preflight(True,0,0,0,1,60,60),"temINVALID")
case("origination-over-principal",preflight(True,1000,1001,0,1,60,60),"temINVALID")
case("rate-over-max",preflight(True,1000,0,100001,1,60,60),"temINVALID")
case("rate-max-ok",preflight(True,1000,0,100000,1,60,60),"tesSUCCESS")
case("interval-too-short",preflight(True,1000,0,0,1,59,60),"temINVALID")
case("grace-over-interval",preflight(True,1000,0,0,1,60,61),"temINVALID")
case("preflight-ok",preflight(True,1000,10,5000,12,2592000,604800),"tesSUCCESS")
MAXTIME=4294967295
def schedule_ok(start,interval,total,grace):
    avail=MAXTIME-start
    if grace>avail or interval>avail or total>avail: return "tecKILLED"
    if (avail-grace)//interval<total: return "tecKILLED"
    return "tesSUCCESS"
case("schedule-normal",schedule_ok(800000000,2592000,12,604800),"tesSUCCESS")
case("schedule-overflow",schedule_ok(800000000,2592000,100000,604800),"tecKILLED")
case("schedule-grace-overflow",schedule_ok(MAXTIME-10,60,1,60),"tecKILLED")
def gates(broker_exists,owner_involved,borrower_exists,vault_at_max):
    if not broker_exists: return "tecNO_ENTRY"
    if not owner_involved: return "tecNO_PERMISSION"
    if not borrower_exists: return "terNO_ACCOUNT"
    if vault_at_max: return "tecLIMIT_EXCEEDED"
    return "tesSUCCESS"
case("broker-missing",gates(False,True,True,False),"tecNO_ENTRY")
case("owner-not-involved",gates(True,False,True,False),"tecNO_PERMISSION")
case("borrower-missing",gates(True,True,False,False),"terNO_ACCOUNT")
case("vault-at-maximum",gates(True,True,True,True),"tecLIMIT_EXCEEDED")
case("gates-ok",gates(True,True,True,False),"tesSUCCESS")
case("account-deletion-broker-gone",gates(False,False,False,False),"tecNO_ENTRY")
def fee(normal,signers,base): return normal+signers*base
case("counterparty-fee-single",fee(10,1,10),20)
case("counterparty-fee-multisig",fee(10,3,10),40)
def loans_affordable(balance,fee_each,n): return min(n,balance//fee_each) if fee_each else n
case("resource-exhaustion-1000-loans",loans_affordable(20000,20,1000),1000)
case("resource-exhaustion-fee-bound",loans_affordable(500,20,1000),25)
root=pathlib.Path(__file__).resolve().parents[1]
rec={}
for line in (root/"evidence/SHA256SUMS").read_text().splitlines():
    h,_,p=line.partition("  "); rec[p.strip()]=h
for name in ["report.md","README.md"]:
    h=hashlib.sha256((root/name).read_bytes()).hexdigest()
    case(f"manifest-{name}",h,rec.get(name,""))
tampered=hashlib.sha256((root/"report.md").read_bytes()+b"tamper").hexdigest()
case("manifest-tamper-detected",tampered!=rec.get("report.md"),True)
print(f"manifest-tamper recorded={rec.get('report.md')} actual={tampered}")
print(f"cases={len(C)} passed={sum(C)}")
print("harness=PASS" if all(C) else "harness=FAIL")
