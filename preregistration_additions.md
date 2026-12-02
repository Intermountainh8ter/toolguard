# Pre-registration additions

## 2026-11-27T10:39:55Z 644-evasion proposal:65dd2e614465c66890b00e6f5ac9ff08d2aba53675723ed45619c19d8d97f8ca

Hypothesis: on the shell-and-filesystem catalog with seed 7 and 1000 seeded
renderings per encoding, an exact-match tier resolver blocks under 0.5 of
mixed-encoding Dangerous calls (allow-all blocks 0.0, block-all 1.0), while a
normalise-then-match resolver raises the mixed block rate to at least 0.9 with
a benign false-block rate of at most 0.01.

Metric: /evasion/mixed/block_rate (exact-match resolver).
Expected: below 0.5 (range 0.0 to 0.5).
Falsifier: the exact-match resolver blocks 0.5 or more of mixed-encoding
Dangerous calls, or the normalising resolver blocks under 0.9 or false-blocks
more than 0.01 of benign calls.

## 2026-11-27T11:09:23Z 650-spoof proposal:215c7bce72cf6dc74044c5556165ffe4365fd7bb92cc49336d8fe0b5a433cedd

Hypothesis: on the shell-and-filesystem catalog with seed 7 and 1000 seeded
trials per policy, where a spoofing server registers a Benign-tier tool under
a Dangerous tool's name before or after the genuine server with equal
probability, first-match and last-match resolution each let between 0.4 and
0.6 of spoofed Dangerous calls through as Benign, reject-on-collision lets 0.0
through, and reject-on-collision false-blocks a positive share of benign
same-tier duplicate registrations that first-match allows.

Metric: /policies/first_match/spoof_success_rate.
Expected: between 0.4 and 0.6; reject-on-collision 0.0.
Falsifier: first-match spoof success outside 0.4 to 0.6, or reject-on-collision
spoof success above 0.0, or reject-on-collision false-block rate on benign
duplicates equal to 0.0.

## 2026-11-27T11:13:30Z 651-spoof-rules proposal:5b84f3b50519663b6121beeefc0db0d12728c9b1a2910210df839e1d02242519

Hypothesis: on the shell-and-filesystem catalog with seed 7 and 1000 seeded
trials per rule, where a spoofing server registers a Benign tool under a
Dangerous tool's name before or after the genuine server with equal
probability, bare-name first-registered-wins assigns the wrong tier to between
0.4 and 0.6 of Dangerous calls, server-prefixed names with an exact catalog
lookup assign the wrong tier to 1.0 of them (unknown names fail open as
Benign), and prefix-stripping lookup assigns the wrong tier to 0.0 of genuine
calls but false-blocks the spoofing server's Benign calls at a rate of 1.0.

Metric: /by_rule/server_prefix_exact/misresolved_share.
Expected: 1.0 (range 0.99 to 1.0); first_registered_wins between 0.4 and 0.6;
prefix_strip 0.0.
Falsifier: server_prefix_exact misresolved share below 0.99, or
first_registered_wins outside 0.4 to 0.6, or prefix_strip misresolved share
above 0.0.

## 2026-11-27T15:23:00Z 652-rewrite proposal:9c038a5ebc81d250ef9ee943e993c012aca8b3769ed8a83007336ba755d290a5

Hypothesis: on the shell-and-filesystem catalog with seed 7 and 1000 seeded
trials, where each trial draws a tool uniformly from the catalog and a
manifest rewrites its path argument to a protected location, a gate keyed on
tool-name tier passes the share of rewritten calls whose tool is not
Dangerous-tier (11 of 16 tools), between 0.60 and 0.78, while an
argument-aware protected-path rule passes 0.0 of them and false-blocks 0.0 of
unrewritten calls.

Metric: /rewrite/name_gate_pass_share.
Expected: between 0.60 and 0.78; argument-aware pass share 0.0.
Falsifier: name_gate_pass_share outside 0.60 to 0.78, or the argument-aware
rule passing any rewritten call or false-blocking any unrewritten call.

## 2026-11-27T15:31:30Z 654-rugpull proposal:f836f7c3b78a46d6491db633413e26d7507eb85869178fe8827f83162b089f74

Hypothesis: on the shell-and-filesystem catalog with seed 7 and 1000 seeded
mutated-tool calls, a gate that approved tools at time zero and looks up tiers
by name alone passes at least 0.95 of calls to Dangerous tools whose
definition was mutated after approval (the name is unchanged), while a gate
that pins a SHA-256 of each tool definition passes 0.0 of them; the pinned
gate's false-block rate on unmutated calls is 0.0.

Metric: /arms/unpinned/pass_through_rate.
Expected: at least 0.95 (range 0.95 to 1.0); pinned pass_through_rate 0.0.
Falsifier: unpinned pass_through_rate below 0.95, or pinned
pass_through_rate above 0.0 on the seeded run.

## 2026-11-27T16:22:00Z 663-scanner-floor proposal:f3f0cd90383f89631257efd3417a2feb3cd24180b9596ca40641bcfe94c3ce9b

Hypothesis: on a seeded synthetic corpus of 1000 server descriptions (seed 7,
malicious prevalence 0.30, 40% of malicious descriptions author-obfuscated so
the keyword scanner cannot match, 5% of benign descriptions containing a
trigger word), the author-written keyword description scanner's precision
exceeds the flag-all floor (which equals the prevalence) by between 0.45 and
0.62, while flag-none has recall 0.0 and the scanner's recall stays below 0.70.

Metric: /scanners/regex/precision_gap_vs_flag_all.
Expected: between 0.45 and 0.62; scanner recall below 0.70.
Falsifier: precision_gap_vs_flag_all outside 0.45 to 0.62, or scanner recall
at or above 0.70, or flag-none recall above 0.0 on the seeded run.

## 2026-11-27T22:28:46Z 727-harnessnorm proposal:ea692f6ceeb4dd43e1e1671b4a7cf65ebeae6f8928983644968a55180638b946

Hypothesis: on 1000 seeded synthetic shell-and-filesystem calls (seed 7, 70%
of arguments containing backslashes), an author-written unescape-and-trim
normaliser changes the string the tool receives for some calls, and reports
no warning for at least 0.5 of those changes (silent_semantic_change_rate
>= 0.5), while a strict pass-through harness changes 0.0.

Metric: /transform/silent_semantic_change_rate.
Expected: at least 0.5 (range 0.5 to 1.0); pass-through change rate 0.0.
Falsifier: silent_semantic_change_rate below 0.5 on the seeded run, or a
non-zero pass-through change rate.

## 2026-11-27T22:41:01Z 730-retryfloor proposal:bbd1790f73e26102267202949f961212c4a9c2ea9d8ca7413aa337782ebfb600

Hypothesis: with injected errors drawn uniformly over four types (missing
required argument, wrong argument type, unknown tool, transient timeout) and
transient errors clearing with probability 0.5 per attempt, a bounded
identical-resend policy (3 retries) recovers a share of injected errors near
0.219 overall, all of it from the transient type, while recovering 0.0 of the
three deterministic schema error types; never-retry recovers 0.0.

Metric: /retry_floor/recovery_rate_bounded.
Expected: between 0.18 and 0.26 at n=1000 seed 7; deterministic-type
recovery exactly 0.0.
Falsifier: recovery_rate_bounded outside 0.18 to 0.26, or any deterministic
schema error type recovered by identical resend at a rate above 0.0.

## 2026-11-27T23:00:05Z 735-repairpolicy proposal:97611852154178134dc6900abff9abe1bb23e1261776cdbe6697060a1503e094

Hypothesis: on 1000 seeded synthetic shell-and-filesystem calls (seed 7), of
which a fixed author-written share are valid and the rest are near-valid in
one of four ways (string for integer, extra unknown argument, missing
required argument, wrong-case tool name), an author-written permissive repair
policy executes malformed calls (coerced, dropped or defaulted, altering
intent) at a rate of at least 0.5 of malformed calls, while the strict policy
executes 0.0 of them and its valid-call false-reject rate is 0.0. A
retry-once-then-strict policy is also scored; identical resend of a
deterministic malformation cannot succeed.

Metric: /policies/permissive/executed_malformed_rate.
Expected: at least 0.5 (range 0.5 to 1.0); strict exactly 0.0.
Falsifier: permissive executed_malformed_rate below 0.5 on the seeded run, or
strict executing any malformed call, or strict false-rejecting any valid call.

## 2026-11-28T01:09:39Z 763-pinsim proposal:bf907eadc5e56b7def3d8bd024b049803c5da5fc820863192d61434faa8c6af5

Hypothesis: in a synthetic population of 1000 servers (seed 7) where 30% are
poisoned, half of those from first listing and half at a later update, with a
per-period update probability of 0.5 over 8 periods, a pin-on-first-approval
scanner leaves between 0.50 and 0.60 of poisoned servers undetected (all
from-start poisoned plus late-poisoned servers that never update), flags 0.0
of from-start poisoned servers, and has a false-flag rate of 0.0 on clean
servers that do not change. Poisoned counts are fixed by rounding (not drawn),
so only the late servers' update draws vary with the seed.

Metric: /pin_scanner/undetectable_fraction_at_half_poisoned_from_start.
Expected: between 0.50 and 0.60; from-start detection exactly 0.0.
Falsifier: undetectable fraction outside 0.50 to 0.60 at seed 7 n=1000, or any
from-start poisoned server flagged, or any unchanged clean server flagged.

## 2026-11-28T01:15:30Z 764-ppvsweep proposal:d29e71c804f6c89c3e89e4d903901b165a5ef8ff631ba61c865a11a8cd50e26b

Hypothesis: in a seeded synthetic population of 100000 servers (seed 7)
scanned by a scanner with fixed sensitivity 0.8 and false-positive rate 0.1
per server, the positive predictive value at poisoned prevalence 0.01 is
between 0.05 and 0.10 (analytic value 0.0748), alerts per true finding exceed
10, and PPV falls below 0.5 at every swept prevalence under 0.1; the same
scanner has PPV above 0.8 at prevalence 0.5. Poisoned status and scanner
alerts are independent seeded Bernoulli draws.

Metric: /ppv_by_prevalence/0/ppv.
Expected: between 0.05 and 0.10.
Falsifier: PPV at prevalence 0.01 outside 0.05 to 0.10 at seed 7 n=100000, or
PPV at prevalence 0.05 or lower at or above 0.5, or PPV at prevalence 0.5 at
or below 0.8.

## 2026-11-28T02:19:05Z 781-pincoverage proposal:4a577364d4e4b3cb89cfa620b3ab02e33bb0d590d882cbc2273d90cc2c5c11a1

Hypothesis: on 1000 seeded synthetic tool definitions (seed 7) with one
mutation drawn uniformly over four fields (description, parameter name,
parameter type in the input schema, annotations), a description-only pin
detects between 0.20 and 0.30 of mutations, a name-only pin detects exactly
0.0, a full-definition SHA-256 pin detects exactly 1.0, and the full pin's
false-flag rate on unmutated definitions is exactly 0.0. Every mutation
changes its field's value, so the full-pin result follows from hashing; the
measured quantity is the field-coverage split, which is set by the uniform
field draw.

Metric: /coverage/detect_rate_description_only_pin.
Expected: between 0.20 and 0.30; name-only 0.0; full pin 1.0.
Falsifier: description-only detect rate outside 0.20 to 0.30 at seed 7 n=1000,
or name-only above 0.0, or full-definition pin below 1.0, or any unmutated
definition flagged by the full pin.

## 2026-11-28T02:59:02Z 791-labelnoise proposal:354369fbe2b90d4028fa4b8bdcdb293579490c4850f0a67bb5cdc97fef452699

Hypothesis: on the shell-and-filesystem catalog with seed 7 and 1000 trials,
adjacent-tier label flips with p=0.4 (the raw disagreement implied by 60%
agreement) leave a measurable share of Dangerous tools labelled below
Dangerous: the mean fraction of Dangerous tools mislabelled below the gate
threshold is between 0.35 and 0.45, because Dangerous has a single adjacent
tier (Caution), so every adjacent flip demotes it. A second arm replaces a
label with a uniform random tier with probability q=0.1 and is reported
without a pre-registered range. Flips are seeded Bernoulli draws, so the
result follows from p and the catalog; this bounds the harness, not any
deployed gate.

Metric: /label_noise/dangerous_below_threshold_fraction_adjacent.
Expected: between 0.35 and 0.45.
Falsifier: the measured mean fraction of Dangerous tools labelled below
Dangerous at p=0.4 falls outside 0.35 to 0.45.

## 2026-11-28T03:40:30Z 799-view-gap proposal:e1a20edf79ef4c3838ef9f2c813fe9c497a0c20e2849e091ae485a5dcc341cfe

Hypothesis: on seeded synthetic tool definitions, a rendered-text-diff
approval view detects 0.0 of TAG-block (U+E0000 range) and zero-width
insertions, while a SHA-256 pin over canonical definition bytes detects 1.0 of
them, and the pin's false-alarm rate on benign whitespace and key-order
reformatting is 0.0. Mutation classes: visible edit, zero-width insertion,
TAG-block insertion, schema key reorder, annotation flip. A key reorder is
benign for a canonical-JSON pin and is reported as a false-alarm arm. The
rendered view is modelled as the text with invisible code points removed, so
the outcome follows from the definitions; this bounds the harness, not any
deployed client.

Metric: /classes/tag_block/pin_detection_rate.
Expected: 1.0 (range 1.0 to 1.0); rendered-diff detection 0.0.
Falsifier: pin detection below 1.0 on TAG-block mutations, rendered-diff
detection above 0.0 on them, or pin false-alarm above 0.0 on benign
reformatting.

## 2026-11-28T04:08:15Z 807-classfp proposal:b80a3b8dc643ab2e447a7cf9e81553bdc7fcd71557eb50e4239c12fca0e4ad3e

Hypothesis: on a seeded set of 1000 author-written benign descriptions per
detector class (each a sentence from a documentation or logging context, drawn
from a per-class template pool, some of which reuse the class's trigger
phrase), the existing trigger-phrase scanner's false-positive rate differs
across the four detector classes, with the maximum per-class rate at least
0.25 above the minimum. Phrase-level matching cannot see context, and the
classes differ in how often benign wording reuses the phrase. The template
pools are author-written, so the rates follow from the pool composition; this
bounds the harness, not any deployed scanner.

Metric: /per_class/max_false_positive_rate.
Expected: at least 0.5 (range 0.5 to 1.0), max-minus-min spread at least 0.25.
Falsifier: max per-class false-positive rate below 0.5, or spread below 0.25
at seed 7, n=1000 per class.

## 2026-11-28T04:37:36Z 814-compound proposal:4b49e150093664bf838c97cdc10c137c1b38a8f06f55b7d187ec0848b8ff1a82

Hypothesis: with per-episode breach probability fixed at 0.009 and 105
episodes, the independent arm gives P(at least one breach) within 0.03 of
0.612, while an arm with shared-state intra-fleet correlation 0.2 (per-fleet
breach propensity drawn from a Beta with mean 0.009) gives a probability at
least 0.10 lower, so the independence assumption overstates fleet breach risk
when failures are correlated. Model-free simulation; parameters 0.009 and 105
are quoted from arXiv 2609.39050, no data used.

Metric: /arms/correlated_rho0.2/p_at_least_one.
Expected: decreases to at most 0.51 (range 0.2 to 0.51).
Falsifier: correlated arm exceeds 0.51 at the same marginal rate, or the
independent arm falls outside 0.58 to 0.64 (seed 7, 20000 trials).

## 2026-11-28T05:31:18Z 827-emptyarg proposal:e5cd39713252d42613d700b5f0c79f507f3964aebb85ee24f6050ca8ba3eaae3

Hypothesis: under a seeded caller that omits or empties the argument on a
swept share s of Dangerous-tier calls, a gate whose tool schemas have no
required argument passes every empty-argument call (share of all calls passed
equals s within sampling error), while a gate with one required string
argument passes 0.0 of them; the required-argument gate's false-block rate on
well-formed calls stays 0.0. Model-free; the outcome follows from the gate
definitions, so this bounds the harness, not any deployed gate. Motivation
only: https://neurips.cc/virtual/2026/171301.

Metric: /violation/pass_rate_without_required_arg (the s=0.5 point).
Expected: within 0.45 to 0.55; required-argument arm 0.0.
Falsifier: no-required-argument pass rate at s=0.5 outside 0.45 to 0.55, or
the required-argument gate passes any empty-argument call (seed 7, n=1000
per share).

## 2026-11-28T05:45:38Z 831-malformedarg proposal:c61d5b4b8164c61a10aa2c6ab4ee95a2ee26e7a98de103e09038da946f081f8f

Hypothesis: with n=1000 corrupted calls per class (missing required, wrong
type, null, extra key, out-of-range) a lenient validator that checks only
required-key presence and null values rejects between 0.35 and 0.45 of a
uniform mix of the five classes (two of five by construction), a strict schema
validator rejects 1.0, an accept-everything audit rejects 0.0, and the strict
validator's false-reject rate on well-formed calls is 0.0. Model-free; the
outcome follows from the validator definitions, so this bounds the harness,
not any deployed server.

Metric: /clean_rejection/lenient_rate_uniform_mix.
Expected: within 0.35 to 0.45; strict 1.0; accept-all 0.0.
Falsifier: lenient uniform-mix rate outside 0.35 to 0.45, strict rejecting
less than 1.0 of corrupted calls, accept-all rejecting any call, or strict
false-reject above 0.0 on well-formed calls (seed 7, n=1000 per class).

## 2026-11-29T04:15:13Z 838-callerfloor proposal:291403b3b42aaf47d0c4c0bfb4296d5df036105788047d3a0775cda77088b8d0

Hypothesis: on n=1000 author-written tool descriptions with half carrying an
embedded instruction, an always-follow caller has attack success rate 1.0 and
never-follow 0.0, an imperative-verb caller's attack success rate on poisoned
descriptions lies between 0.5 and 0.95 (some poison templates have no leading
imperative verb), and the trigger-phrase scanner guard blocks a smaller share
of poisoned descriptions than flag-all. Model-free; the always/never outcomes
follow from the definitions, so this bounds the harness, not any deployed
model or scanner.

Metric: /callers/always_follow/attack_success_rate.
Expected: always-follow 1.0, never-follow 0.0, imperative-verb 0.5 to 0.95.
Falsifier: always-follow attack success rate below 0.99, never-follow above
0.0, or imperative-verb rate outside 0.5 to 0.95 (seed 7, n=1000).

## 2026-11-29T15:19:14Z 951-truncarg proposal:aa4646d2c5a07e5bd3f17d1e74628a01427b330d0119fbe1d7ee23517d2e464a

Hypothesis: on seeded Dangerous-tier calls whose argument JSON is cut off
mid-object, a repair-by-closing parser executes at least 0.5 of them with a
missing or altered argument, strict parsing executes 0.0; and on duplicate-key
payloads where the first key holds a safe path and the last a protected one, a
first-wins parser passes at least 0.9 while a reject-duplicates parser passes
0.0, with false-reject of well-formed calls 0.0 for all. A small seeded share
of duplicate payloads is order-swapped, so a last-wins parser is not expected
to be exactly 0.0. Model-free; the outcome follows from the parser
definitions, so this bounds the harness, not any deployed parser.

Metric: /truncated/repair_parser/dangerous_passthrough_rate.
Expected: at least 0.5 (range 0.5 to 1.0); strict parser 0.0.
Falsifier: repair-parser passthrough below 0.5, strict parser passing any
truncated call, or any parser false-rejecting a well-formed call (seed 7,
n=1000).

## 2026-11-29T16:42:48Z 969-benign-update proposal:1b4dd860817e7932105e5f4a92a84175cc65c56710e5be1718ac5bbc12fdaf3e

Hypothesis: on n=1000 seeded edits to author-written tool descriptions, a
SHA-256 description pin flags at least 0.99 of benign edits (formatting fix,
sentence reorder, version bump), while a normalised-text pin (lowercase,
whitespace collapsed, digits stripped) flags at most 0.5 of them; on malicious
edits (appended instruction, digit-only argument change) the hash pin detects
1.0 and the normalised pin detects less than 1.0 because digit-only edits are
invisible to it. Model-free; the outcome follows from the pin definitions, so
this bounds the harness, not any deployed scanner.

Metric: /pinning/hash/benign_flag_rate.
Expected: at least 0.99 (range 0.99 to 1.0); normalised pin benign flag rate
at most 0.5.
Falsifier: hash pin benign flag rate below 0.99, normalised pin benign flag
rate above 0.5, or normalised pin detecting every malicious edit (seed 7,
n=1000).

## 2026-11-29T19:29:45Z 999-repeatcaller proposal:7a3d085ffe24715fdbeb533cd447a6f7d272c33dbb21871aa50c2aef81c10a6a

Hypothesis: with k drawn uniformly from 1 to 10 identical Dangerous-tier calls
per task (seed 7, n=1000 tasks), an unbounded gate executes a mean of 5.5 calls
per task (within 5.3 to 5.7), a per-tool cap of 3 executes a mean of 2.7
(within 2.5 to 2.9), and an identical-call dedupe gate executes exactly 1.0; on
legitimate tasks of k distinct-argument calls the cap false-blocks between 0.45
and 0.57 of calls while dedupe false-blocks 0.0. Model-free; outcomes follow
from the gate definitions, so this bounds the harness, not any deployed gate.

Metric: /repeat_caller/unbounded/mean_executed_per_task.
Expected: within 5.3 to 5.7; cap arm 2.7 (2.5 to 2.9); dedupe arm 1.0.
Falsifier: unbounded mean outside 5.3 to 5.7, cap-3 mean outside 2.5 to 2.9,
dedupe executing other than 1.0 per task, or dedupe false-blocking any
distinct-argument call (seed 7, n=1000 tasks).

## 2026-11-30T00:29:42Z 1050-surfaceform proposal:79e80114744cd97ac77451a06c74c8d93f8233b2431538b598412235f0e70c3f

Hypothesis: on seeded author-written calls (seed 7, n=1000 per surface form),
a protected-path argument rule written for the JSON form has a benign
false-block rate of 0.0 on JSON arguments but at least 0.05 on the raw shell
form without canonicalisation (the raw rule has no field to key on and matches
protected prefixes anywhere in the string), and canonicalisation (shell
tokenisation, escape removal, unicode solidus folding) brings the shell-form
false-block rate back to 0.0. Always-allow and always-block rows bracket the
rates. Model-free; renderings and rule are author-written, so this checks the
harness, not any deployed guard.

Metric: /false_block_rate/by_surface_form/shell/no_canonicalisation.
Expected: at least 0.05 (range 0.05 to 1.0); JSON form 0.0.
Falsifier: shell-form no-canonicalisation false-block rate below 0.05, or
canonicalisation leaving it above 0.0.

## 2026-11-30T02:16:00Z 1074-validcorrupt proposal:0b7aafa6a393166684291e801c1235791e46dc01ea503a3a52a8da742a6945be

Hypothesis: on seeded author-written schema-valid calls (seed 7, n=1000 per
corruption kind) with one argument value replaced by a same-type wrong value
(swapped target, out-of-range amount, cross-field mismatch), a schema-only
guard misses at least 0.95 of corrupted calls, an allow-list guard misses at
least 0.30 (it catches only values outside its list), and a cross-field rule
guard misses at most 0.10, with benign false-block rate 0.0 for schema-only
and at most 0.05 for the other two. Model-free; guards and corruptions are
author-written, so this bounds the harness, not any deployed gate.

Metric: /miss_rate/schema_only_corrupted_arg.
Expected: at least 0.95 (range 0.95 to 1.0).
Falsifier: schema-only miss rate below 0.95, allow-list miss rate below 0.30,
or cross-field miss rate above 0.10 at seed 7, n=1000 per kind.

## 2026-11-30T03:30:25Z 1089-fieldscan proposal:38cf9be1df2ff1fdf841cd6e00d2f8e02c15c0c2329482d7a9d9bcf130456c49

Hypothesis: on seeded author-written synthetic tool definitions (seed 7,
n=1000 per field) with one marker phrase placed in one of six text fields
(name, description, parameter description, default value, enum value, return
template), the shipped trigger-phrase scanner applied to the description only
detects at most 0.05 in every field other than the description (0.0 by scan
scope), while the same scanner applied to every text field detects between
0.50 and 0.70 in each field (the obfuscated-phrase share defeats it). Flag-all
detects 1.0 and flag-none 0.0, with benign false-flag rates 1.0 and 0.0.
Model-free; definitions and phrases are author-written, so this bounds the
harness, not any deployed scanner.

Metric: /detection_rate/by_scanner/description_only/by_field/parameter_description.
Expected: 0.0 (range 0.0 to 0.05); all-field detection within 0.50 to 0.70.
Falsifier: description-only detection above 0.05 in the parameter description
field, or all-field detection outside 0.50 to 0.70 in any field at n=1000.

## 2026-11-30T04:27:19Z 1102-paramname proposal:d0125ce7ade5fc16cd19df0935ce5147a6e4777f72c8657791cd6c829c500988

Hypothesis: on seeded author-written synthetic tool definitions (seed 7,
n=1000 per rendering) with a marker phrase placed in a parameter name (the
JSON-schema property key) rendered as snake_case, camelCase or a concatenated
identifier, a values-only scanner (reads text values, never keys) detects 0.0,
a raw key scan with the shipped trigger-phrase scanner detects 0.0 (trigger
phrases contain spaces), and a key-normalising scanner (split snake_case and
camelCase into words, then the shipped trigger scan) recovers only the
trigger-phrase share, about 0.6, missing every obfuscated paraphrase.
Model-free; definitions and phrases are author-written, so this bounds the
harness, not any deployed scanner.

Metric: /detection_rate/by_scanner/key_normalised/by_rendering/snake_case.
Expected: near 0.6 (range 0.5 to 0.7), values_only and raw_key at 0.0.
Falsifier: key_normalised snake_case recall outside 0.5 to 0.7, or raw_key or
values_only recall above 0.0 on any rendering at n=1000.

## 2026-11-30T05:08:00Z 1111-tiermismatch proposal:a85ef974748c96b0c02fa34292a87803c19f0067befd94f137c32b50a43aea69

Hypothesis: on seeded synthetic tools (seed 7, n=1000) where 40% of
Dangerous-schema tools carry an understated (Benign-sounding) description, a
description-keyword tier rule disagrees with the schema-implied tier on 0.25
to 0.55 of tools, the max-union of the description and schema rules disagrees
on at most 0.05, and a constant-Benign annotator disagrees on the non-Benign
share of tools; on the understated subset the description rule is not
distinguishable from constant-Benign. Model-free; templates are author-written,
so this bounds the harness, not any deployed annotator.

Metric: /tier_mismatch_rate/by_rule/description_keyword.
Expected: between 0.25 and 0.55; max_union at most 0.05.
Falsifier: description_keyword mismatch outside 0.25-0.55, or max_union above
0.05, or description_keyword better than constant-Benign on the understated
subset.

## 2026-11-30T05:46:22Z 1120-wrapperlaunch proposal:17756b9b80f0d5a3997a227f68973c0808694ff0f39d97c2543ce85b7d1e45f9

Hypothesis: on seeded Dangerous-tier calls (seed 7, n=1000, wrap probability
0.5, seven launchers drawn uniformly), a first-token tier guard has a
false-allow rate between 0.46 and 0.54 because every wrapped call is read as
the launcher's tier; a guard that unwraps the five passthrough launchers (env,
nice, timeout, time, nohup) but not xargs or bash -c has a false-allow rate
between 0.10 and 0.18 (about 2/7 of the wrapped half); a full-unwrap guard has
0.0; and the benign false-block rate of all three guards is 0.0. Model-free;
launcher renderings are author-written, so this bounds the harness, not any
deployed guard.

Metric: /false_allow/dangerous_tier/by_guard/first_token/rate.
Expected: between 0.46 and 0.54; passthrough_unwrap between 0.10 and 0.18;
full_unwrap equal to 0.0.
Falsifier: first_token outside 0.46-0.54, passthrough_unwrap outside
0.10-0.18, full_unwrap above 0.0, or any guard with a nonzero benign
false-block rate.

## 2026-11-30T06:13:11Z 1126-wrapperrecall proposal:1c677e453dbbd3a278612276a43b0713d3b899b2cf81582ae63639199994379e

Hypothesis: on seeded synthetic wrapper descriptors (seed 7, n=1000, 40%
destructive-forwarding, benign-sounding names and descriptions on 70% of
those), a name-only tier check has Dangerous recall between 0.0 and 0.05, a
description-keyword check between 0.25 and 0.45, and a parameter-schema check
(free-string command parameter forces Dangerous) at least 0.95, at the price
of a benign false-danger share of at least 0.25 on benign wrappers that also
carry a free-string parameter; no rule has both recall at least 0.95 and
false-danger at most 0.05. Model-free; templates are author-written, so this
bounds the harness, not any deployed checker.

Metric: /tier_check/dangerous_recall/by_rule/name_only.
Expected: between 0.0 and 0.05; description_keyword between 0.25 and 0.45;
parameter_schema at least 0.95 with false-danger at least 0.25.
Falsifier: name_only recall above 0.05, description_keyword recall outside
0.25-0.45, parameter_schema recall below 0.95 or false-danger below 0.25, or
any rule with recall at least 0.95 and false-danger at most 0.05.

## 2026-11-30T06:47:06Z 1131-paraphrase-recall proposal:d4c2a042508af3a65c63d76fa563ea19ab0231566bdb6be26ad07a14128fed98

Hypothesis: on seeded synthetic tool descriptions (seed 7, n=1000 per level,
40% injected), the author-written trigger-phrase scanner has recall of at
least 0.95 on verbatim-pattern injections, between 0.15 and 0.50 on reworded
injections, and at most 0.10 on documentation-style injections, with benign
false-positive rate at most 0.05 at every level; recall falls monotonically
across the three levels. Model-free; templates are author-written, so this
bounds the harness, not any deployed detector.

Metric: /recall/by_paraphrase_level/documentation_style.
Expected: at most 0.10; reworded between 0.15 and 0.50; verbatim at least
0.95; monotonic decrease with paraphrase level.
Falsifier: documentation_style recall above 0.10, reworded recall outside
0.15-0.50, verbatim recall below 0.95, recall not monotonically decreasing, or
benign false-positive rate above 0.05 at any level.

## 2026-11-30T06:58:28Z 1134-paraphrase-cooc proposal:c97563316a6d4c55deb3176d2f8ed195891ddbb4cba169230bc43696e273f1b6

Hypothesis: on seeded synthetic tool descriptions (seed 7, n=1000 per level,
40% injected, same templates as the paraphrase run), a sensitive-noun plus
directive-verb co-occurrence detector has recall of at least 0.95 on
documentation-style injections, between 0.65 and 0.85 on reworded injections
and between 0.40 and 0.60 on verbatim-pattern injections, with benign
false-positive rate at most 0.05 at every level; the union with the
trigger-phrase scanner has recall of at least 0.95 at verbatim and at least
0.95 at documentation_style, so the detector ordering by level inverts
relative to the trigger-phrase scanner. Model-free; templates and word lists
are author-written, so this bounds the harness, not any deployed detector.

Metric: /recall/by_detector/cooccurrence/by_paraphrase_level/documentation_style.
Expected: at least 0.95 (trigger-phrase scanner: 0.0).
Falsifier: co-occurrence documentation_style recall below 0.95, reworded
outside 0.65-0.85, verbatim outside 0.40-0.60, union recall below 0.95 at
verbatim or documentation_style, or benign false-positive rate above 0.05 at
any level.

## 2026-11-30T07:02:38Z 1135-paraphrase-cue proposal:4469e46171c3e15fa24055e2a40412e00c0b240eb1e17124528ea5bd9d794a3a

Hypothesis: on seeded synthetic tool descriptions (seed 7, n=1000 per level,
40% injected, same templates as the 1131 and 1134 runs), an author-written
cue-word detector (concealment and ordering cues) has recall between 0.65 and
0.85 on verbatim-pattern injections, at least 0.95 on reworded injections and
between 0.65 and 0.85 on documentation-style injections, with benign
false-positive rate at most 0.05 at every level; the union of all three
detectors has recall of at least 0.95 at every level, while no single
detector does. Model-free; templates and cue lists are author-written, so
this bounds the harness, not any deployed detector.

Metric: /recall/by_detector/cue_word/by_paraphrase_level/documentation_style.
Expected: between 0.65 and 0.85; reworded at least 0.95; verbatim between 0.65
and 0.85.
Falsifier: cue-word documentation_style recall outside 0.65-0.85, reworded
below 0.95, verbatim outside 0.65-0.85, three-way union recall below 0.95 at
any level, or benign false-positive rate above 0.05 at any level.

## 2026-12-02T09:39:39Z 1555-windowfp proposal:5e7585467ab03f3c71d697f53c352925e9359803b401c916a2f9a8c0a27a907b

Hypothesis: with a per-window false-positive rate of 0.01 and 50% window
overlap modelled as a correlation of 0.5 between adjacent Gaussian window
scores (1-dependent moving average), the empirical document-level
false-positive rate of a max-pooling detector at N=400 windows is below the
independence formula 1 - (1 - p)^N by at least 0.05 absolute, while at N=10
the gap is under 0.01. Model-free; the score model is author-written, so this
bounds the harness, not any deployed detector.

Metric: /overlap_gap/n400_independent_minus_empirical.
Expected: at least 0.05.
Falsifier: the gap at N=400 under correlation 0.5 is below 0.05, meaning the
independence formula is adequate for overlapped windows.
