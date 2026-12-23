# Review

Read this when reviewing a change to this repository. It carries the part of
each principle that no rule here can decide -- the judgment -- and nothing that
a rule already refuses.

Do NOT re-enforce the static rules. They run on every change and they run
first; repeating their findings costs a reviewer's attention and buys a second
opinion nobody asked for. The rules already active here are:

- `catalog-reference-current`
- `catalog-tests`
- `catalog-validate`
- `no-local-merge`
- `no-merge-commit`
- `no-private-repo-names`
- `no-restated-line`
- `no-running-os-identity-metadata`
- `no-stale-hook-pins`
- `prevent-ai-author`
- `prevent-public-push`
- `removed-function-named`
- `review-current`
- `workflow-declares-permissions`

Everything below is a constraint whose remainder is a judgment. For each, the
claim is what it asserts, the scope says when it binds, and the questions are
what to ask of a change.

## Axiomatic Design
Each functional requirement should be satisfiable by adjusting its design parameter without affecting the other requirements, directly or in a stated order, and among alternative designs that meet this condition the one with the highest probability of satisfying its requirements is the better.

**Applies when**
- Two or more requirements of a component are met by settings, fields, keys or code paths a change can adjust, including a change that makes one of them serve two requirements.
- Alternative designs are being compared and each can be stated as which parameter meets which requirement.
- Some parameters can be set only after others, and that order is not written down.

**Ask**
- Which requirements does this change touch, and which parameter is each met by?
- Does one parameter now serve two requirements, so adjusting it for one moves the other?
- Where one parameter must be set before another, is that order written where the next person changing it will read it?
- When alternatives were compared, what evidence says each is likely to meet the requirements, and were only designs with independent requirements compared?

## Bounded Waits
A call that blocks on another party, whether a network request, a child process, a lock, a queue read or a human prompt, carries a timeout or a deadline chosen from what the caller can afford to wait. When the bound is reached the wait ends, the resources it held are released, and the caller receives a failure it can report, retry or degrade on, never an indefinite hang.

**Applies when**
- Code calls a network service, a database, a child process or another program whose progress it does not control.
- Code acquires a lock, reads a queue or channel, or joins a thread or task that another party completes.
- A tool runs unattended, as in CI, a hook or a scheduled job, where nobody is watching for a hang.
- A request passes through several services, each of which waits on the next.

**Ask**
- Which calls in this change wait on another process, host, lock or person, and what bounds each wait?
- Where does each bound come from, and is it shorter than the deadline of whoever is waiting on this code?
- When the bound is reached, what does the caller receive, and is that failure reported rather than swallowed?
- If the timed-out operation had side effects, is it safe to retry, or can its outcome be checked?
- Does this run unattended, and if it hangs, what ends it and what does it record?

## Complete Mediation
Authority must be verified on every access to a protected object or effect, on every path that can reach it, and not only on the path the designer had in mind.

**Applies when**
- A protected effect is reachable through more than one interface, tier, or tool.
- Caching, delegation, or convenience wrappers can shortcut an earlier authorization decision.
- New surfaces are added over time to a system whose checks were written for the original surface.
- A request's network location or origin is being read as its authorization, as inside a perimeter.

**Ask**
- What are all the paths that reach this effect, including manual, scripted, and agent-driven ones?
- Which of those paths meets the control, and what evidence shows it?
- When a new interface is added, does it inherit the check or does someone have to remember to add it?
- Is the same rule body reached from every seam, or has it been reimplemented per seam?

## Conform to the Upstream Model
An interface over objects another party defines, whether an API, a page, a terminal screen, a command or a configuration file, exposes the same objects with the same containment and identifiers as that party's model, and one operation for each upstream operation it supports. An upstream operation it does not support is stated as missing where the object is shown, and is never offered through a different operation whose side effect happens to reach it.

**Applies when**
- An interface creates, lists, changes or removes objects that a kernel API, protocol, daemon interface, configuration format or neighbouring tool already defines.
- The interface is built one feature at a time, so no single change compares its objects and operations with the upstream's whole set.
- Users or agents will act in the upstream's own tools or documentation as well as in this interface.
- A need is about to be met by an operation whose name denotes something else, because the operation that denotes it does not exist yet.

**Ask**
- Which party defines the objects this interface exposes, and what objects, containment and operations does that party's model have?
- Which upstream operations does this interface expose, which does it leave out, and is each one left out stated where the object is shown?
- Is any need met by an operation whose name denotes something else, because the operation that denotes it is missing?
- Where the product's model differs from the upstream's, is that a written decision with a translation layer and a reason, or features added in the order they were asked for?

## Confused Deputy
A program that holds authority of its own and acts on a resource a less privileged requester designated, checking only its own authority, becomes an instrument through which the requester reaches what it could not reach directly.

**Applies when**
- A program runs with privileges its callers lack, such as a setuid binary, a CI job holding a write token, or a service account.
- An agent acts for a user and chooses targets from input that the user or a third party supplied.
- A shim or hook intercepts a command, interprets its arguments, and performs effects with its own credentials or configuration.
- Input that names a resource, such as a path, URL, repository, or recipient, arrives from a less trusted party.

**Ask**
- Whose authority does this code exercise when it acts on a name it was handed?
- Which inputs designate a resource, and who supplied them?
- Could a caller, or text a caller controls, direct this deputy at something the caller cannot reach itself?
- When an agent or shim acts for a user, is the target checked against the user's authority or only against its own?

## Consistent Frame
Pages of one product share one frame. Navigation, header, footer and content width are written once in a shared layout and appear in the same place and order on every page. A page whose frame differs states why, in the template it declares.

**Applies when**
- A product has more than one page or screen.
- Navigation, legal links, help or account controls recur across its pages.
- Pages are added by different changes over time.

**Ask**
- Is each piece of shared chrome written in one layout, or repeated or omitted per page?
- Do pages of the same kind render the same frame at the same width?
- Is the difference between kinds declared in a template, or set by a runtime flag?

## Conway's Law
Any organization that designs a system will produce a design whose structure is a copy of the organization's communication structure.

**Applies when**
- More than one team, site, or vendor contributes to the system.
- The cost of communication differs substantially between parts of the organization.
- A proposed architecture draws boundaries that do not line up with team boundaries.
- A reorganization is planned or has just happened, and the architecture has not caught up.

**Ask**
- Which teams will build and change the components on each side of this interface, and how often do they talk?
- Where does the intended architecture cross a team boundary it cannot sustain, or ignore one it cannot remove?
- Did a recent reorganization change communication paths this design assumes?
- Is a team change being proposed in order to reshape the architecture, and is that stated as its intent?

## Current Stack
Each choice of language, runtime, framework, library, toolchain, or service is made on today's evidence of fit and upkeep, and a choice carried forward from an earlier design needs a reason that holds now; that it was already in use is not one.

**Applies when**
- A design or change picks a language, runtime, framework, library, toolchain, or hosted service, including by extending an existing one.
- The incumbent choice is chosen in the proposal because other parts already use it, not because of what it offers now.
- The incumbent is past its support window, is no longer maintained, or no longer receives security fixes.
- A newer option has a maintained release line and a migration path whose cost can be estimated.

**Ask**
- Which language, runtime, framework, library, toolchain, or service does this design choose, and is each maintained today, judged by its release history, support window, and advisories?
- Where the choice is the one already in use, what current reason supports it other than that it was there?
- What would it cost to move to the alternative, and is that cost smaller or larger than the cost of staying put as the incumbent ages?
- Is the reason for the choice written where a later reader will find it, with the date it was judged?

## Defense in Depth
Protect critical assets and actions with multiple controls that fail differently and cover prevention, detection, containment, and recovery.

**Applies when**
- Consequences justify more than one control.
- Controls can be made meaningfully independent.
- Detection and recovery matter in addition to prevention.

**Ask**
- How does each layer fail differently?
- Which layer detects failure of another?
- Can the layers be tested independently and end to end?
- When this layer fails, what is the blast radius, and which layer contains it?

## Deterministic Tests
A test's outcome depends only on the code under test and the inputs the test itself supplies. Time, random values, the order tests run in, the scheduling of threads and the state of a network service or a shared file are fixed by the test, or replaced by a substitute it controls, and a test waits for an event by observing it, not by sleeping for a guessed duration.

**Applies when**
- A test reads the current time or date, generates random values, or depends on a timeout or a sleep.
- A test shares state, such as a file, a database, an environment variable or a global, with other tests.
- A test calls a network service, a real filesystem location outside its own temporary directory, or a process it did not start.
- A test exercises threads, async tasks or child processes whose interleaving is not fixed.

**Ask**
- Does any test here read the clock, a random source or an environment variable it did not set?
- Does any test sleep for a fixed time to wait for something, and could it wait for the event instead?
- Would these tests pass if run in reverse order, in parallel, or one at a time?
- Does any test reach a network service or a path outside its own temporary directory, and is it kept out of the gate if so?
- Where a test draws random inputs, is the seed recorded so a failure can be replayed?

## Easy Reversal of Actions
An action a person takes through an interface can be taken back by that person, from the place they took it and with about the effort it took, for as long as they are likely to notice the mistake. An action that cannot be taken back says so before it runs.

**Applies when**
- A person changes, moves, hides, sends or deletes something, and the system could keep what it needs to restore the earlier state.
- An action is frequent or easily triggered by a slip, as with a key, a swipe or a bulk selection.
- A command installs, enables or rewrites something the person may want to take back, including when an agent does it for them.

**Ask**
- How does the person take this action back, and is the way back where they took the action?
- Is it available for as long as they need to notice the mistake?
- What does reversing it leave behind, and does the interface say so?

## Economy of Mechanism
A mechanism whose errors stay invisible in normal use must be small and simple enough to verify completely, because its flaws surface only under the attack or accident it exists to stop.

**Applies when**
- The mechanism is a guard, parser, or policy evaluator whose wrong acceptance is not observable in ordinary use.
- Assurance has to come from review, exhaustive testing, or proof rather than from field experience.
- Features, flags, or configuration keys are proposed for a component that other components trust.

**Ask**
- Which part of this change is trusted to refuse, and how large is it after the change?
- Could every path through the mechanism be enumerated in review, and was it?
- Does a new option belong inside the protected mechanism, or can it live in untrusted code that calls it?
- Is the mechanism short because it is simple, or because it hands the hard case to configuration it interprets?

## End-to-End Principle
Functions requiring application-level knowledge should be implemented or verified end to end, even when lower layers provide performance or reliability assistance.

**Applies when**
- The guarantee depends on application semantics.
- Intermediate layers cannot observe all relevant state.
- Lower-layer checks can be treated as optimization rather than proof.
- Data crosses several hops that each check their own link, and only a checksum or signature made at the source and verified at the destination covers the whole path.

**Ask**
- Which layer has enough context to prove the actual objective?
- Is a lower-layer guarantee being mistaken for end-to-end correctness?
- What evidence reaches the endpoint after partial failure?
- Does the health check exercise the dependency the request actually needs?

## Enforcement Needs a Trigger
A constraint becomes machine enforcement only when it is expressed as a decidable predicate over an observable subject, bound to a condition that fires it and to evidence it emits when it fires. A constraint that cannot say when it applies or what it saw is guidance, and must be shipped and read as guidance.

**Applies when**
- A constraint is about to be added to a linter, hook, policy file, alert rule, or a prompt assembled for a model.
- A rule's payload is prose rather than a match, a diff, or a state comparison.
- Someone proposes carrying design guidance in a runtime configuration.
- A reviewing tier is proposed for the part of a constraint no predicate captures, and the question is what stops it becoming the always-emitted prose this record refuses.

**Ask**
- What input is this rule known to match, and is that input checked in?
- What event causes this rule to run, and over which files or subjects?
- What does it print when it refuses, and can the reader locate the cause from that alone?
- If this rule can never fire, what in the system would reveal that?
- For the part that cannot be mechanized, where does it live so that whoever builds the check reads it?

## Fact Once Per Screen
A screen shows each fact once; a second view of an item exists only to add facts its first view lacks, and repeats nothing of the first view but the item's name and state as its heading.

**Applies when**
- An item is shown in a list or summary and again in a view of its own.
- One screen renders the same field from two components, such as a header and a panel.
- A detail view is proposed or reviewed, and the question is what it shows that the summary does not.

**Ask**
- Which facts on this screen appear more than once, and which component owns each?
- What does this detail view show that its list row does not, beyond the item's name and state?
- Is every fact the person needs to act on shown where they act on it?

## Fail Fast and Explicitly
When continuing cannot satisfy the contract safely, detect the condition at the earliest reliable boundary and return an explicit failure with evidence.

**Applies when**
- The violated condition can be detected reliably.
- Continuing would corrupt state, mislead callers, or increase recovery cost.
- A caller can handle or escalate the failure.

**Ask**
- Is the failure detected at the boundary that owns the invariant?
- Would continuing preserve a truthful and safe contract?
- Does the error say what failed and, where it is known, what its reader can do next, with enough evidence for recovery?

## Follow Published Standards
A part whose behavior a published standard specifies should conform to that standard, cite it by number and version, and be tested against its examples or conformance suite, so that peers, tools, and reviewers can check it against a text other than the code.

**Applies when**
- The part reads or writes a format, speaks a protocol, or implements an algorithm that a published standard specifies: timestamps, URIs, JSON, email addresses, TLS, password hashing, version strings.
- What it emits will be consumed by tools or peers the author does not control.
- A security property depends on the part, so the standard's review history is evidence a private design lacks.
- The standard publishes test vectors or a conformance suite a test can run.

**Ask**
- Which standard specifies what this part reads, writes, or computes, is it cited by number and version where the code is, and has it been obsoleted or amended since?
- Which subset or profile of the standard is implemented, and what happens on input that uses the rest?
- Is conformance tested against the standard's own examples, test vectors, or conformance suite?
- Where this departs from the standard, is the departure written down, and which peers will it break?

## Goodhart's Law
When a measure becomes a target, it ceases to be a good measure, because those it measures move the number by means that decouple it from what it was chosen to indicate.

**Applies when**
- A metric gates, ranks, rewards, or reports on the people or agents who can influence it, or a coverage count, such as a test coverage percentage or an 'N of M rules carry a principle' figure, is published as progress and could be raised by adding annotations rather than enforcement.
- The metric can be moved by actions that leave the underlying goal where it was.
- An optimizing agent, human or automated, is given the metric as its objective.

**Ask**
- What is the cheapest action that raises this number without advancing the goal it stands for?
- Is this measure used to diagnose, or is someone rewarded or gated by it?
- What evidence besides the number shows the goal moved, such as a planted fault that must be caught?
- If an agent optimizes against this metric, what stops it from satisfying the letter and not the intent?
- Could an actor or agent profit from creating or enlarging the problem in order to satisfy this reward or gate?

## Graceful Degradation
When a dependency or resource fails, retain a clearly identified subset of safe and useful behavior rather than presenting total failure or false success.

**Applies when**
- A useful subset can be served without violating safety or truthfulness.
- The degraded state can be detected and communicated.
- Recovery and reconciliation are defined.
- Dependency failure is expected in normal operation, so the degraded path is designed and exercised in advance rather than improvised during an incident.

**Ask**
- Which capabilities remain safe and truthful without this dependency?
- How is degraded mode visible to users and operators?
- What state must be reconciled after recovery?

## High Cohesion, Low Coupling
Components should contain behavior that belongs to one coherent responsibility and depend on other components through the smallest necessary contracts.

**Applies when**
- Responsibilities and change patterns can be identified.
- Dependencies can be narrowed without duplicating authority.
- The boundary corresponds to a meaningful lifecycle or ownership unit.
- Packages are released and reused as units, so what changes together and what is reused together decide where a boundary goes.

**Ask**
- Which responsibility unifies this component?
- Which dependencies are essential rather than convenient?
- Does a caller reach through one object to a second one's internals, or depend on an interface wider than the part it uses?
- Do the things that change together live together, or do recent changes repeatedly cross this boundary, and do the things reused together ship together?
- Does a stable package depend on a volatile one, and are the packages most depended on also the most abstract?

## Host-Owned Logs
Write a diagnostic log that must outlive the process to the facility the host already provides for logs, such as the platform log, the service manager's journal, or the standard streams handed to one, so that retention, access and reading are the host's; write a log file of the program's own only where its user names one.

**Applies when**
- A program's events must be readable after the process or its terminal is gone, as when a client hangs and is closed by hand.
- The host provides a log facility its operators already read, such as unified logging, a systemd journal, or a supervisor that collects the standard streams.
- The alternative is a writer, rotation, and retention policy of the program's own.

**Ask**
- Who rotates and deletes this log, and does the program have to?
- Can an operator read it with the tool they already read the host's logs with?
- Where the host's facility keeps an event only in memory or only while someone listens, is that loss stated, and does the level chosen survive it?
- Is any file the program writes for logging one its user asked for?

## Hyrum's Law
With a sufficient number of users of an interface, every observable behavior of it will be depended on by somebody, regardless of what the contract promises.

**Applies when**
- An interface has many consumers the maintainer does not know individually, or has been stable long enough for implicit reliance to accumulate.
- Behavior beyond the documented contract is observable: ordering, timing, error text, output formatting, defaults; or consumers' configuration and tooling read its identifiers, names or generated documents, which makes them a contract whether or not they are declared one.
- A change is being judged safe on the ground that it alters only undocumented behavior.

**Ask**
- What does this change alter that a consumer can observe, including behavior the contract does not mention?
- Who consumes this interface, and which of them does the maintainer not know about?
- Has this unpromised behavior been stable long enough that reliance has probably formed, and should it be varied deliberately instead?
- If a consumer breaks, is there a deprecation path, or only a changelog entry?

## Identify the Instance
Text that asks a reader to act on one of several instances of the same kind, such as two hardware keys of one model, two phones or two accounts on one service, names the instance by identifiers the reader can check against what is in front of them: those printed on it, reported by its tool or shown by the service, such as model and serial number. A nickname may accompany them once it is defined against them, and never replaces them.

**Applies when**
- More than one instance of the same model or kind is in play, as with a primary and a backup key or two devices enrolled in one account.
- Acting on the wrong instance has a cost: a retry counter, a lockout, a reset, lost data or a lost spare.
- The instances carry or report identifiers, such as a serial number printed on the device or listed by its tool.

**Ask**
- Are several instances of the same kind in play, and which one does this text mean?
- Is that instance named by an identifier the reader can see on it or in its tool's output?
- Is any nickname used here defined against those identifiers before it is used alone?
- Is an identifier published here sensitive, and would a part of it serve?

## Immutable Releases
Once a version is published, its tag and its assets do not change; fix a defect by publishing a new version, and withdraw a release that is incomplete or compromised rather than rewrite it.

**Applies when**
- Others pin, verify, cache or mirror releases by version or tag.
- Assets are signed or checksummed.

**Ask**
- Does any script move, delete or force-push a tag?
- Can an asset be replaced under an existing version?
- Is the platform's immutable-release setting on where it exists?

## Information Hiding
Module boundaries should conceal design decisions likely to change, exposing only the stable information required by clients.

**Applies when**
- A representation, algorithm, policy, or external dependency is likely to change.
- The hidden decision has a coherent owner.
- Clients can operate through a smaller stable contract, or be written against a declared interface rather than a concrete implementation, so the implementation can be replaced behind it.
- Layers can be stacked so that each uses only the operations of the one beneath and never its representation.

**Ask**
- Which design decision is this boundary hiding?
- What client knowledge would cause ripple effects if exposed?
- Is diagnostic visibility preserved without making internals part of the contract?

## Informed Consent for Consequential Actions
An effect that is hard to reverse and falls outside what the invoked operation denotes requires that the specific effects be disclosed in terms the user can evaluate, that declining be possible without abandoning the rest of the work, and that the recorded approval bound the action to what was shown.

**Applies when**
- The effects land on data or systems the user owns and the tool does not.
- Reversal is impossible, lossy, or needs knowledge the user does not have.
- The effects are not entailed by the operation the user asked for.
- A person is present to answer, or a prior approval specific to this action was recorded.
- The action is taken on the user's behalf by an agent or automation they cannot watch.

**Ask**
- What exactly will change, and would the user recognize it from this description?
- Can the user decline this part and still get the rest of what they asked for?
- Is the previewed plan produced by the same code that applies it?
- What does this do when no one is there to answer -- refuse, or proceed?
- When the set of effects grows in a later version, what makes it ask again rather than reuse the old approval?

## Jevons Paradox
When an efficiency gain lowers the unit cost or latency of a resource whose demand is elastic, total consumption can rise rather than fall, so aggregate budgets, quotas, and capacity limits must remain enforced instead of being relaxed on the assumption that unit savings reduce total load.

**Applies when**
- An optimization reduces unit cost, latency, or friction for a shared service, API, CI runner, storage tier, or model call.
- Callers are automated, self-service, or elastic enough to expand call volume when unit cost drops.
- A change proposes removing or raising rate limits, quotas, timeouts, or spend caps because each call is now cheaper.
- Capacity or cost projections extrapolate total savings linearly from a per-unit speedup.

**Ask**
- Is demand for this resource fixed, or can callers, scripts, or agents expand volume once each call is cheaper or faster?
- Does this change keep aggregate quotas, rate limits, timeouts, or budget caps in place alongside the unit optimization?
- If call volume grows faster than unit cost fell, which downstream limit or bill fails first?
- Are total consumption and spend monitored separately from per-unit efficiency?

## Lead With the Work
A product's home screen leads with the objects of the person's task, the work they come back to resume or start, and shows the resources that host or configure that work as properties of it, with their management on pages of their own.

**Applies when**
- A home screen, front page or first list a person sees after signing in is being designed or reviewed.
- The product holds both units of the person's work, such as sessions, documents, tasks or workspaces, and the resources that run or hold them, such as machines, servers or environments.
- The question is which object a home or list page is about, and which it shows only as a property.

**Ask**
- What does a person come back to this product to do, and which object is that task about?
- Does the home screen lead with that object, or with a resource the person must pick before reaching it?
- How many steps does it take to resume the work last used, and to start new work?
- Is each resource shown as a property of the work, with its management on a page of its own?

## Least Astonishment
An operation should confine its effects to what its name and context already denote to the people who invoke it, and any effect beyond that must be visible at the point of use rather than discoverable only afterwards.

**Applies when**
- The user brings an expectation from a convention, a neighboring tool, or an earlier version of this one.
- The operation touches state the user owns and the tool does not.
- The surprising effect is paid for by the user rather than by the author.
- Discovery happens after the fact, when the cheap moment to object has passed.

**Ask**
- What does the name of this operation promise, and what does it actually touch?
- If this changes a default, what does a user who upgrades without reading anything experience?
- Is the extra behavior disclosed where the decision is made, or would a user learn of it only from documentation or after it had happened?
- Whose expectation is being matched, and what is the evidence that they hold it?

## Least Common Mechanism
Every mechanism shared by more than one principal is a potential channel between them and one point whose failure or compromise reaches all of them, so shared mechanism should be no more than the function requires.

**Applies when**
- Two or more principals, tenants, or repositories run on the same process, host, cache, runner, or credential.
- A component is updated centrally and starts behaving differently for every consumer at once.
- Timing, cache state, or shared files could carry information across a trust boundary.
- A function could live in a per-consumer component rather than in a shared service.

**Ask**
- Which principals share this mechanism, and does it cross a trust boundary between them?
- What can one consumer observe or change about another through it?
- If this shared component ships a defect, how many consumers does it reach before anyone notices?
- Is the change sharing the owner of a fact, or sharing the machinery that acts on it?

## Rule of Least Power
Choose the least expressive language or interface that suffices for the purpose, because each increment of expressive power removes an increment of what others can analyze, transform, or reuse without running it.

**Applies when**
- A format, configuration surface, or rule language is being chosen or extended.
- Consumers other than the author will read, validate, diff, or transform what is written in it.
- A field is about to accept an expression, a template, a script, or a regular expression where a closed value would do.
- The need is understood well enough to state what the weaker form cannot express.

**Ask**
- What is the weakest form that expresses every real case here, and what does this form add beyond it?
- Which consumers read this artifact, and which of them can still analyze it without executing it?
- Where a field accepts an expression or a script, what closed value would have served, and why was it not enough?
- If an escape hatch is needed, is it one named place, or does power leak into every field?

## Make Illegal States Unrepresentable
Where practical, encode invariants in constructors, types, schemas, or state machines so downstream code receives only valid states.

**Applies when**
- The invariant is stable and can be expressed in the representation.
- Construction passes through a controlled boundary.
- Invalid states do not need to be preserved for diagnosis or migration.
- Input crosses a boundary where it can be parsed once into a type that carries the check, rather than validated and passed on as the raw value.

**Ask**
- Which invalid combinations recur in checks or incidents?
- Can the invariant be enforced once at construction?
- Does the representation include real transitional states rather than pretending they do not exist?

## Separate Mechanism from Policy
Implement stable mechanisms that provide capability, and express changeable policy separately so decisions can evolve without rewriting the machinery.

**Applies when**
- The same capability serves multiple policies or environments.
- Rules change more often than the underlying mechanism.
- Policy can be represented explicitly and reviewed.

**Ask**
- Which behavior is stable capability and which is changeable rule?
- Who is authorized to change the policy?
- Can invalid policy be rejected before execution?
- Does a shared mechanism, its defaults or its messages carry the value, name or example of the one consumer whose case prompted the change, which belongs in that consumer's policy?

## Modality Independence
Information an interface conveys does not depend on a single sense, and a function it offers does not depend on a single input method. Each is also available in a form that software can determine, as text with its name, role and state, and can be operated without a pointer, so that the person, their device or their assistive technology chooses the modality.

**Applies when**
- Meaning is carried by color, shape, position, sound, motion or an image.
- A function is reached by hovering, dragging, a gesture, speech or precise pointing.
- A custom control replaces one the platform provides with its name, role and state built in.

**Ask**
- If color, sound, position or the image were removed, what information here would be lost?
- Can each function be reached and operated with a keyboard alone, or by another program?
- Does each control expose its name, role and state to software?

## Namespaced Identifiers
Give a name that external tooling filters, routes, or subscribes on, such as a log subsystem, a bus name, a package or provider identifier, a namespace the publisher controls, written in the form the host's convention prescribes (its domain in reverse-DNS order where the convention has one, else its registered project name), and change it only through announced deprecation.

**Applies when**
- A name is read by tooling or people outside the program to find, filter, or route its output or messages.
- Two publishers could choose the same short name on one host or in one registry.
- The host or registry has a naming convention for such names, such as reverse-DNS for a unified-logging subsystem or a D-Bus name.

**Ask**
- Which tools or readers outside the program match this name, and what do they match it by?
- Is the namespace one the publisher holds, written in the form the host's convention prescribes?
- Could another publisher on the same host or registry choose the same name?
- If this name has changed, where is the deprecation announced, and how long is the old name emitted beside the new?

## Natural Mapping
Where several controls act on several targets, or a control and its effect each have a direction, the arrangement of the controls corresponds to that of the targets and effects: by nearness, by the same spatial layout, order or grouping, by movement in the same direction, or by a convention the people who use it share. Which control acts on which target is read from the arrangement, not memorized or looked up.

**Applies when**
- Several similar controls, such as knobs, switches, buttons, keys, gestures or ports, act on several similar targets.
- A control has a direction or a sequence, and so does its effect: up and down, more and less, next and previous, open and close.
- A person picks a target by position or number, as with a numbered choice, a row of shortcut keys or the order of a command's arguments.

**Ask**
- Before reading any label, which target would the people who use this expect each control to act on, what in its place, order, direction or grouping tells them so, and is that the target it acts on?
- Does the correspondence still hold when targets are added, reordered, hidden or mirrored for another reading direction, or seen from the other side?
- Where no arrangement can correspond, how does each control identify its target at the moment of use, and what does picking the wrong one cost?

## No Placeholder Pages
An address that navigation, a link or a document lets a person reach renders a page that does what its link promised, or redirects to one that does. A page that is not ready is not linked and not deployed, and an address with nothing behind it answers not found, never a placeholder that says coming soon, under construction or nothing at all.

**Applies when**
- A product, a documentation site or a repository's documents link to pages that other changes are meant to write.
- Navigation or a menu lists sections, and a section is added before its content.
- A route or a document file is created ahead of the content it will hold.

**Ask**
- Does every link, menu entry and route this change adds reach a page that does what the link promises?
- Does any page this change adds say only that its content is coming, or render an empty template?
- Does an address with nothing behind it answer not found, or does it answer success with a placeholder?
- If a page is partial, does it say what it covers and what it does not?

## Observability
A system should emit structured, correlated evidence sufficient to explain relevant state transitions, decisions, dependencies, latency, and failures without reproducing every incident.

**Applies when**
- The system has distributed execution, asynchronous work, agents, or external dependencies.
- Operators need to distinguish failure modes.
- Evidence can be emitted without violating privacy or security.

**Ask**
- Which failure modes can current telemetry distinguish?
- Can one user-level operation be followed across model and tool calls?
- What sensitive information must be redacted or omitted?

## Observe the Rendered Interface
A claim about what a person sees or does is verified by rendering the interface and observing it, at the sizes, themes and states the person uses, and comparing pages with their siblings. A review that only reads source reports the rendered properties as not inspected.

**Applies when**
- A change or review touches pages, layout, navigation or copy.
- The product renders at more than one size or theme.
- A review is summarised as covering an interface.

**Ask**
- Was the interface rendered, and at which widths, themes and states?
- Were sibling pages compared side by side?
- Which rendered properties does this review report as not inspected?

## Omit Needless Words
A sentence or a comment earns its place by telling the reader something the surrounding text or code has not: a fact, a reason, a constraint or a real uncertainty. A sentence that announces the next one, a clause that restates the one before it, a hedge that admits no doubt, an answer to an objection nobody raised and a comment that repeats its code carry none of these and are deleted, not shortened.

**Applies when**
- Text is written for a reader who will act on it: documentation, a commit message, a pull request or issue body, an error message, a comment.
- A sentence's whole content is that another sentence follows, or what an earlier one said.
- A qualifier softens a claim without naming what is uncertain.
- A comment uses only words the code beneath it already contains.

**Ask**
- If this sentence were deleted, which fact, reason or constraint would the reader lose that the text before it and the code beside it do not give?
- Does each hedge name what is uncertain, or could the claim be stated plainly?
- Does this comment say why, under what constraint or with what consequence, or does it repeat the line under it?
- Did cutting remove a reason or an uncertainty along with the filler?

## Open Design
The protection a mechanism gives must not depend on an attacker's ignorance of how it works. What is kept secret is a key, password or credential that is small, held by few and replaceable without changing the mechanism, and the design is open to the review of people who did not write it.

**Applies when**
- A mechanism decides access, authenticity or integrity: a guard, a policy evaluator, a token scheme, a cipher or protocol.
- The mechanism is distributed as source or as a binary, or its behavior can be probed by the party it constrains, such as a coding agent running under a hook.
- A bypass, override or waiver is being added, and the question is whether it is documented and whether its use leaves a record.
- A value compared against in the code is the same in every installation.

**Ask**
- If the party this mechanism constrains read its source and its documentation, what would still stop them?
- Which values here are secret, and can each be replaced without changing or redeploying the mechanism?
- Is every bypass, override and waiver written in the documentation, and does using one leave a record?
- Does a comparison, an encoding or a home-made cipher stand where a key would?

## Parameterize, Do Not Enumerate
If two units of code differ only in a constant, they are one unit with an unextracted parameter. Naming the constant in the identifier moves it out of the type system and into the namespace, where the count grows as the product of the value sets rather than their sum, nothing forces the copies to stay consistent, and the next value needs an author instead of a caller.

**Applies when**
- Two or more units differ only by a literal, an enum member, a key, or a path.
- A unit's name encodes an argument rather than the operation.
- A general method exists in a library and the surface exposing it does not accept the same range.
- A one-off helper is about to be written for scaffolding, a probe, a fixture, or a script.

**Ask**
- What differs between these units, and is it only a value?
- Does the name contain an argument? If the value moved into the signature, what would the name become?
- Does the layer underneath already accept the range this layer does not, and why does the narrowing exist?
- If the next value is needed tomorrow, does someone call this or edit it?
- If this is deliberately one case of many, where is that written, and what refuses the second copy?

## Principal-Agent Problem
Whenever a person, vendor, subsystem, or AI agent acts on behalf of a principal under asymmetric information and imperfectly aligned objectives, the principal must verify outcomes independently and bound the agent's authority rather than rely on the agent's self-report or let the agent alter its own acceptance checks.

**Applies when**
- An AI agent, script, vendor, or delegated team acts on resources owned by another party.
- The principal cannot directly observe every intermediate step the agent took.
- A workflow relies on the acting party's self-report that checks ran or passed.
- The acting party has write access to the tests, policy, or gate that evaluates its own work.

**Ask**
- Who is the principal bearing the long-term cost here, and who is the agent acting on their behalf?
- Does acceptance depend on the agent's self-report, or on an independent check the agent cannot falsify?
- Can the acting agent edit, skip, or disable the tests, hooks, or policy that judge its change?
- Which actions or costs remain invisible to the principal when the task finishes?

## Psychological Acceptability
Protection mechanisms must be easy enough to apply correctly and routinely that the user's mental model of the protection matches what the mechanism actually does; otherwise compliance decays and the mechanism's real coverage falls to zero.

**Applies when**
- The control sits on a path a person or agent traverses many times a day.
- Bypassing is possible and cheaper than complying.
- The control produces failures on legitimate work, not only on the case it targets.

**Ask**
- How often will this fire on legitimate work, and what does the person do next?
- Is the cheapest response to a failure a fix, or turning the check off?
- Is there a scoped way in for a tree that does not yet comply, such as a baseline or a ratchet?
- Six months from now, what evidence would show this is still enabled everywhere it was installed?

## Replace Before Release
While an interface has no consumer outside the code released with it, make an incompatible change by replacing the old shape in one step; pay for compatibility paths, staged migrations and parallel old shapes only once someone outside depends on the interface.

**Applies when**
- The product or interface is pre-release, such as a 0.y.z version with no public users.
- Every consumer is changed and released together with the interface, or is pinned by its own maintainer.
- Data can be recreated, or migrated in one step.

**Ask**
- Does anything outside this release depend on the old shape?
- Is the old shape removed in the same change, or kept beside the new one?
- Does the version say the change breaks?

## Reuse Maintained Components
Do not hand-roll a function that a maintained component already provides at adequate fit, because the component carries the edge cases, platform coverage, and fixes of every user it has, while a private copy carries only the cases its author met.

**Applies when**
- A change implements something a widely used library, standard-library module, or tool already provides: parsing a standard format, quoting for a shell, splitting arguments, installing a toolchain, cryptography.
- The hand-rolled form is short enough to look obviously correct, so its untested edge cases are not visible in review.
- The same helper exists, or is about to, in more than one repository.
- A candidate component exists whose maintenance can be judged from evidence: release history, open advisories, and how many projects depend on it.

**Ask**
- Which maintained library, standard-library module, or tool already does what this code does, why was it not used, and if it was rejected, is the reason written beside the code: poor fit, size against the need, licence, or maintenance?
- Which inputs and platforms has the hand-rolled form been run on, and which has the maintained component met that this one has not?
- Is the chosen component maintained, judged by its release history, open advisories, dependents, and its Contributor Absence Factor over the commits on its default branch in the 12 months before the reading, stated with that window, the source of the commit list, and the date it was read, and who updates it here?

## Optimize for Reversible Decisions
For uncertain, noncritical choices, favor designs and commitments whose consequences can be observed and reversed at acceptable cost before scaling them.

**Applies when**
- The decision is uncertain and can be staged.
- Rollback or migration can be designed explicitly.
- Delay has its own opportunity cost.
- A schema or interface change can be made as expand and contract: add the new form, move readers and writers across, then remove the old, so each step can be undone on its own.

**Ask**
- What exactly would rollback restore?
- Which consequences are irreversible outside the system boundary?
- What evidence will trigger consolidation or reversal?

## Robustness Principle
An implementation should be conservative in what it emits and liberal in what it accepts, interpreting nonconforming input whose meaning can be recovered rather than rejecting it.

**Applies when**
- Many independent implementations must interoperate and none controls the others' release cycles.
- The specification is young or ambiguous, and deviations are more likely misreadings than intent.
- The meaning of a deviating input can be recovered without guessing, and accepting it makes no security decision.
- A feedback channel exists through which a tolerated deviation is reported back to its sender.

**Ask**
- Which deviations does this parser accept, and is that list written where a peer implementer could read it?
- Is each accepted deviation's meaning recoverable without guessing, and does any downstream component interpret it differently?
- When input is repaired, does the sender learn of it through an error, a log, or a metric?
- What would it cost to stop accepting this deviation in a year, and who would be broken then?

## Rule of Three
Defer extracting a shared abstraction until the third occurrence of similar code, because two instances rarely reveal which differences are incidental and which are the parameter.

**Applies when**
- The similar units are young, or differ in more than one place, so it is not yet clear which of their differences are essential or what the axis of variation is.
- Removing the duplication later is cheap: the copies are few, local, and owned by one team.
- The shared form would generalize over cases nobody has written yet.

**Ask**
- Is the difference between these copies a single value, or is the axis of variation still unknown?
- How many copies exist now, including those outside this change, and who would notice the next one?
- If the abstraction is extracted now, which instance's quirks would it encode as the general case?
- Do these copies carry a fact that must stay identical, so that drift would be a defect?

## Separation of Concerns
Organize a system so distinct concerns can be understood, changed, tested, and governed independently where their real dependencies permit it.

**Applies when**
- Concerns have different change drivers, owners, policies, or test strategies.
- A boundary can be introduced without duplicating core truth.
- Interactions can be made explicit through contracts.
- Two concerns can be made orthogonal, so that a change to one leaves the other unchanged.

**Ask**
- What distinct reasons would cause this component to change?
- Which concern owns each invariant?
- Does the proposed boundary reduce or merely relocate coupling?

## Separation of Privilege
Where an action is consequential enough, the mechanism should require two or more independently held conditions before it proceeds, so that the compromise or error of any one of them is not sufficient on its own.

**Applies when**
- The action is hard to reverse or lands outside the system, such as a publication, a release, a deletion, or a transfer.
- Two authorizing facts can be held by different parties, stores, or channels that do not share a failure.
- The configuration that permits an action could be changed by the same act the permission is meant to catch.
- One of the authorizations can be answered by a party outside the repository or process being guarded.

**Ask**
- Which independent conditions does this action require, who holds each, and could one edit, one credential, or one person satisfy all of them?
- When the second authority cannot be asked, does the action refuse or proceed?
- Is there an override, and does its use leave a record of who used it?

## Single Authoritative Source
Each authoritative fact should have one explicitly designated ownership and update authority, while replicas, caches, and derived views remain subordinate to that authority.

**Applies when**
- The same fact is represented in multiple services, stores, reports, or workflows.
- Conflicting updates would be materially expensive or unsafe.
- A responsible owner can be assigned at an appropriate domain boundary.
- One fact arrives in several spellings, such as case, encoding, or path form, and is normalized to one canonical form at the boundary so that two copies can be compared for equality.
- Text shown to readers, such as documentation, help text, a message, or a footnote, restates facts another party owns, such as a vendor's documented behavior.
- An interface's current view (page, item, mode) is written both by its address (URL, route) and by state set at runtime.

**Ask**
- Which component owns the canonical meaning and writes?
- Can every copy explain its source and refresh policy?
- What happens when the authority is unavailable?
- Is there exactly one writer for this fact, and what stops a second component from writing it?
- Where text shown to readers restates another party's facts, does it name the source, and does it say anything as that source's fact which the source does not say?
- Is the view derived from the address alone, or does code also set it? Does code re-parse the address the router has already matched?

## Theory of Constraints
End-to-end throughput and latency of a pipeline or service are bounded by its active constraint, so optimization should first identify and relieve that bottleneck and subordinate upstream rates to it rather than complicate non-bottleneck stages.

**Applies when**
- Performance, throughput, latency, or CI/build time is being optimized across a multi-stage path.
- A change adds caching, parallelism, batching, or custom fast paths to improve speed.
- Upstream producers or workers are scaled without checking downstream saturation.
- Profiles, traces, or stage timings can identify which stage limits end-to-end output.

**Ask**
- Which measured bottleneck does this optimization relieve, and what profile or timing evidence names it?
- If this stage runs faster, does end-to-end latency or throughput improve, or does load pile up at a downstream constraint?
- What complexity or failure modes does the optimization add if the constraint sits elsewhere?
- Once this constraint is relieved, which stage limits the system next?

## Unix Composability
Prefer small, focused mechanisms connected through stable, inspectable interfaces so that complex behavior can be assembled rather than embedded in one indivisible program.

**Applies when**
- A domain can be decomposed into transformations or tools with stable boundaries.
- Intermediate results are useful to inspect, store, or reuse.
- The operational cost of composition remains lower than the cost of integration.
- An interface will be driven by scripts or agents as well as by a person at a keyboard.

**Ask**
- Is each component focused on one coherent transformation or capability?
- Can outputs be inspected and consumed without private knowledge?
- Can a script or an agent do everything a person at a terminal can, without a TTY, and tell success from failure by exit status?
- Does a prompt appear only when stdin is a terminal, with a flag, stdin, or structured output as the equivalent?
- Would combining these components preserve a stronger transaction or invariant?

## Unobstructed Work Area
Do not cover, or take input away from, the content the person is working in; send status and diagnostics to a non-overlapping area or to a log, and keep a modal interruption for a decision the person must make before the work can go on.

**Applies when**
- The interface has one primary work area, such as a terminal, an editor, a canvas or a video.
- Overlays, banners, toasts or modal dialogs are being considered for status or notices.

**Ask**
- Does anything overlap the work area while the person works in it?
- Does any overlay take focus or keystrokes from the content?
- Could this notice be a log entry or a non-overlapping indicator instead?

## Use the Full Term
Text that asks a reader to act on one of several things sharing a short form, such as a credential, a key, a slot or an account, names it by the full term its upstream uses for that one thing, or qualifies the upstream's short form with the application or kind it belongs to.

**Applies when**
- A short form is shared by several things in the reader's context: the same device, the same tool, the same product family.
- Acting on the wrong one has a cost: a retry counter, a lockout, a reset, lost data.

**Ask**
- Which things in the reader's context share this short form, and which one does the text mean?
- Does the text name that one by the full term its upstream uses?
- Where the upstream's own prompt or label uses the short form, does the text around it say which credential or key the prompt asks for?

## Use the Upstream Term
Text that names a thing another party defines, such as a vendor's product or credential, a standard's concept, or an upstream tool's command, file or label, uses that party's term for it, spelled as that party spells it. A term the project coins is reserved for a thing no upstream names, and is defined where it is first used.

**Applies when**
- The text names something defined outside the project: a vendor's product, device or credential, a protocol or standard's concept, an upstream tool's command, flag, file or prompt.
- The reader will act in the upstream's interface or look the thing up in the upstream's documentation.
- Several authors or agent sessions write about the same things, so coined terms would diverge.

**Ask**
- Which party defines the thing this text names, what does that party's reference documentation call it, and would a reader who searches that documentation, a prompt or error output for this word find the thing?
- Is any term here coined by the project, does any upstream already name the thing, and is the coined term defined where it is first used?
- Where upstreams disagree, is the term the one used by the interface the reader will act in?

## User Control
Behavior a system starts or continues on its own, whether it moves the view, sets the pace or runs a long operation, yields to the person using it. They can stop it or take over while it runs, their input prevails over the automatic behavior at once, and it does not resume until they ask for it.

**Applies when**
- Something changes the view, focus, selection or pace without the person asking for that change, as when new output scrolls a transcript, a slide advances or a page refreshes.
- An operation the person started, or one an agent runs for them, lasts long enough for them to change their mind.
- The person's input and an automatic behavior act on the same thing, such as a scroll position, a text field or a running plan.

**Ask**
- What does this do without being asked, and how does the person stop it while it runs?
- When the person's input disagrees with the automatic behavior, which one prevails, and does the next update override them again?
- How does the automatic behavior resume, and is that the person's choice?

## Vendor-Neutral Interfaces
Take a mechanism's input as a published format on a file or standard input, so that the caller chooses where it comes from; a provider's name appears only in an example or in the caller's configuration, never in a flag, a type, a source file or a check.

**Applies when**
- An input could come from more than one provider.
- A published format covers the data, such as OpenSSH keys, JWK, PEM, OCI references or URLs.

**Ask**
- Does any flag, type or test name a vendor?
- Could a second provider feed this input without a code change?
- Which published format does the input follow?

## Visibility of System Status
A system tells the person using it that their action was received, what it is doing while they wait, and how it ended, at the place and time they need it to decide what to do next. An outcome that needs the person, or differs from what they asked for, is never silent.

**Applies when**
- An action's effect is not itself immediately visible.
- An operation can outlast the person's attention, which published guidance puts at about ten seconds.
- State that changes what the person should do next can change without them, such as a lost connection, an expired session or work handed to an agent.

**Ask**
- After this action, what tells the person it was received, and how it ended?
- During the longest wait, can they tell working from stuck?
- Which outcomes here would look like success, or like nothing, to the person who has to act on them?

## YAGNI
A feature, option, mode, extension point or configuration key is added when a caller, a user or a filed requirement needs it now. One added because it may be needed later is left out, and the work that keeps the code easy to change, such as refactoring, tests and clear boundaries, is done instead, so the capability is cheap to add on the day it is needed.

**Applies when**
- A change adds a flag, mode, setting, format, hook point or generality that no current caller, user or filed requirement exercises, or an abstraction has one implementation and was introduced for implementations nobody has written.
- A design is justified by a case described as later, eventually, in case or for flexibility.
- A dependency or service is added for a capability the change does not use yet.

**Ask**
- Which current caller, user or filed requirement exercises each option, mode and extension point this change adds?
- If this capability were left out, what would the first caller to need it have to change, and is that change expensive?
- Is anything here justified by later, eventually or in case, and is that need written down anywhere?
- Is the part being deferred a decision that is expensive to reverse, such as a format other parties will read?
- Was refactoring or testing cut on the grounds that nobody needs it yet?
