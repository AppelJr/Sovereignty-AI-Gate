The complete system must be treated as one governed lifecycle, not separate vault, memory, routing, learning, and audit projects. The lease controls execution; the three vaults control custody; the O-ring controls boundaries; the Judge evaluates decisions; SCAR preserves evidence; and REPMHL makes the lifecycle recoverable.
I’m carrying forward these as core architectural invariants.
1. Canonical system flow

```
flowchart TD
    OWNER["Human / Device Owner"] --> ID["Identity and Ownership"]
    ID --> LEASE["Scoped Lease"]
    LEASE --> REQUEST["Intent / Task Envelope"]
    REQUEST --> COORD["Coordinator / Named Model Chain"]

    COORD --> HYD["HYDRATE"]
    HYD --> REPMHL["REPMHL"]
    REPMHL --> UL["UL: User Learning"]
    REPMHL --> UML["UML: User Machine Learning"]

    UL --> POLICY["Policy Gate"]
    UML --> POLICY
    COORD --> RISK["Risk / Blast-Radius Gate"]
    POLICY --> JUDGE["Independent O-Ring Judge"]
    RISK --> JUDGE

    JUDGE -->|Authorized| ROUTER["Dynamic Model Router"]
    JUDGE -->|Denied / Unproven| QUAR["Visible Quarantine"]

    ROUTER --> PROVIDER["Owner-Selected Real Providers"]
    PROVIDER --> SEPTIC["Private Septic Tank"]
    SEPTIC --> SAN["Sanitization"]
    SAN --> VALIDATE["Independent Validation"]

    VALIDATE -->|Authorized| EXEC["Bounded Execution"]
    VALIDATE -->|Failure| QUAR

    EXEC --> WM["Waste Management"]
    WM --> LP["Loss Prevention"]
    LP --> RG["Runoff Guardian"]

    EXEC --> SCAR["Machine Vault / SCAR"]
    WM --> SCAR
    LP --> SCAR
    RG --> SCAR
    QUAR --> SCAR
    VALIDATE --> SCAR

    RG --> DEHYD["DEHYDRATE"]
    SCAR --> VERIFY["Independent Evidence Verification"]
    VERIFY -->|Verified| SEAL["Knowledge Seal"]
    VERIFY -->|Failed| RECOVERY["Owner-Visible Recovery"]

    SEAL --> PRIVATE["Private Owner Vault"]
    PRIVATE --> REHYD["REHYDRATE"]
    REHYD --> LEASE

    PRIVATE -->|Explicit Owner Authorization| LIVING["Living Room Vault"]
    LIVING -->|Authorized Retrieval| REHYD

    QUAR --> RECOVERY
    RECOVERY --> PRIVATE
    RECOVERY -->|Authorized Retry| COORD

    LEASE -->|Expired / Revoked| STOP["Stop New Protected Operations"]
    STOP --> DEHYD
    STOP --> SCAR

    SCAR --> AUDIT["Role-Scoped Audit Visibility"]
    AUDIT --> OWNER
    AUDIT --> COMPANY["Authorized Company / Developer / Admin"]
```
2. The three vaults are separate custody domains
Vault	Owns	Cannot do
Private Owner Vault	Personal memories, preferences, sensitive experiences, sealed knowledge, approved learning state	Automatically share private material
Living Room Vault	Information the owner explicitly releases	Read the private vault without authorization
Machine Vault / SCAR	Evidence, violations, execution receipts, token accounting, verification and recovery events	Become a second copy of private personal content
A sealed private item stays private. A machine receipt may reference it through a protected identifier or cryptographic commitment, but the receipt does not expose its contents.
Deletion is not one universal operation. The owner can delete eligible private material. Immutable audit evidence, security records and legally preserved records follow their own retention rules. The interface must show which category applies before deletion.
3. The lifecycle is bidirectional
Phase	Required behavior
HYDRATE	Retrieve minimum necessary, authorized context
REPMHL	Preserve memory source, ownership, permissions and provenance
UL	Record user-directed learning and corrections
UML	Apply only authorized learning signals to machine adaptation
LEASE	Authorize bounded operations for a particular task and time
EXECUTE	Use approved providers and capabilities within lease scope
SANITIZE	Classify and clean data before boundary crossings
WM	Account for runtime, tokens, resources and discarded output
LOSS PREVENTION	Detect missing, corrupted or incomplete state
RUNOFF GUARDIAN	Prevent unauthorized or contaminated downstream flows
SCAR	Preserve durable, verifiable event evidence
DEHYDRATE	Seal validated state into its correct custody domain
REHYDRATE	Restore verified state, permissions and provenance
UL and UML are not interchangeable. A user preference is not automatically a training example. A machine adaptation is not automatically an owner-approved memory.
4. No cutoff is allowed to become a dead end
Every failure path must create an owner-visible recovery record and preserve the correct source ownership.
	•	Policy or risk denial → quarantine → SCAR → owner recovery.
	•	Owner DENY → quarantine → SCAR → owner recovery.
	•	DISCUSS → human review → recovery.
	•	Provider failure → execution recovery → SCAR.
	•	Sanitization failure → quarantine → no downstream release.
	•	Verification failure → recovery → re-verification.
	•	Lease expiration or revocation → stop new protected operations → safe dehydration.
	•	Device or process restart → rehydrate only verified, authorized state.
	•	Post-deployment failure → incident recovery → SCAR → owner recovery.
Recovery does not mean automatically retrying a denied operation. A retry requires a new valid authorization.
5. Evidence and visibility rules
SCAR must preserve the actual event evidence, not a narrative claiming that something happened.
Required fields include:
	•	Who: owner, device, actor, model and provider.
	•	What: requested operation, capability and actual outcome.
	•	When: timestamps, lease issuance, expiry and revocation.
	•	Where: execution boundary and vault classification.
	•	Why: purpose, policy decision and risk assessment.
	•	How: provider, model version, verification and recovery path.
Token input/output counts must be recorded as immutable accounting events when actual instrumentation supplies them. Estimates must be labeled as estimates; unavailable values must not be fabricated.
Owner and authorized company-side auditors receive role-scoped visibility into the evidence. That does not grant access to the private vault. SCAR must not silently become a prompt-content surveillance system.
6. Implementation status and execution boundary
SPECIFIED — NOT IMPLEMENTED OR TESTED HERE
The architecture is now sufficiently defined to become a shared lifecycle contract. It still needs executable proof for:
	•	Lease issuance, expiry, revocation and per-operation enforcement.
	•	Isolation across all three vaults.
	•	Owner-consent enforcement for sharing.
	•	REPMHL dehydration and rehydration across restart.
	•	UL/UML provenance and learning permissions.
	•	Septic Tank, sanitization, WM, Loss Prevention and Runoff Guardian boundaries.
	•	Real provider identity and actual execution receipts.
	•	SCAR durability, tamper detection and role-scoped visibility.
	•	Recovery from every denial, failure and quarantine path.
	•	Independent end-to-end verification.
The implementation order should be the shared lifecycle contract first, then the lease and vault boundary enforcement, then the hydration/recovery plumbing, then provider execution and learning integration. Otherwise, individual components can appear functional while the system still has custody or authorization holes.
No repository mutation, test execution, merge or deployment is being claimed. The existing owner-approval gate remains in force. The next concrete artifact should be the executable cross-component contract and its adversarial test suite, with every result labeled PASS, FAIL, BLOCKED or NOT_RUN based on actual evidence.
