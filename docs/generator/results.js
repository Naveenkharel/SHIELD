// SHIELD: results document for the report's Results and Conclusion chapters
const fs = require("fs");
const { H1, H2, H3, P, Note, B, N, Code, Tbl, Img, Cap, Break, build } = require("./lib");
const R = "/Users/naveenkharel/SHIELD";
const F = `${R}/evaluation/results/figures`;
const out = process.argv[2] || `${R}/docs/SHIELD_Results.docx`;
const ABL = JSON.parse(fs.readFileSync(`${__dirname}/ablation.json`, "utf8"));

const c = [];
const add = (...x) => x.flat().forEach(e => c.push(e));

// ------------------------------------------------------------------ 0
add(H1("How to use this document"),
  P("Each section gives a figure or table, then **what it shows** and **why it happens**. Sections 1–13 belong in the report's Results chapter, Section 14 (discussion and limitations) in the Discussion, and Section 15 is draft text for the Conclusion. Every number comes from the files in `evaluation/results/` produced on the final code with three newly trained models; the figures are in `evaluation/results/figures/` (200 dpi PNG, ready to insert)."),
  Tbl(["Report item", "Source file"], [
    ["Training curves", "agents/ckpt_v3*/training_log.csv → fig01, fig02"],
    ["Main comparison, Wilcoxon tests, expected outcomes", "evaluation/results/seeds.txt, seeds.csv → fig03–fig06"],
    ["Adaptive attacker", "adaptive.txt, adaptive.csv → fig09"],
    ["Sensitivity analysis", "sensitivity.txt, sensitivity.csv → fig07, fig08"],
    ["Reroute ablation and packet traces", "reroute_ablation.txt, reroute_ablation.csv → fig10"],
    ["Explainability", "explainability/results/shap_summary.txt, shap_latency.txt → fig11"],
    ["Communication overhead", "overhead.txt"],
    ["Attack traffic validation", "pcap/*.pcap, pcap/capture_decode.txt"]], [3, 5]));

// ------------------------------------------------------------------ 1
add(H1("1. Experimental setup"),
  B("**Network:** NSFNET, 14 routers, 21 links (100 Mbps–1 Gbps, 1–10 ms), ns-3."),
  B("**Episodes:** 200 steps of 100 ms (20 s). Attack in about 85 % of episodes (start 3–7 s, intensity 10–100 % of the target's last link, log-uniform); legit flash crowd in about 25 %."),
  B("**Models:** three QMIX models trained from scratch for 600 episodes each with different training seeds (1, 2, 3), on UDP and TCP SYN floods only. ICMP floods, pulsing floods and ramp-up floods were never seen in training."),
  B("**Baselines:** No defence (always Allow), Static rate-limit (RateLimit at every router, always), Rule-based (anomaly-triggered Throttle/Reroute). All run with the same simulator, including the fast tier."),
  B("**Evaluation:** 5 evaluation seeds × 30 episodes per policy, all three attack types (150 episodes per policy and model). Every policy sees exactly the same scenarios (same SHIELD_RUN), so comparisons are paired; significance by the Wilcoxon signed-rank test."),
  B("**Why three models:** a single trained model might be lucky. Reporting three independent runs shows how repeatable the training is (a standard request of reviewers)."),
  H2("1.1 Metrics"),
  P("Every attack and legit packet carries a hidden ns-3 tag that marks its true class. Only the scoring code reads it; the agents and the fast tier never see it, so the defence stays label-free and the tag acts purely as the answer key for grading. All counts are per packet, inside the simulator (`sim_controller.h`, `action-enforcer.h`)."),
  Tbl(["Metric", "Definition", "Better"], [
    ["Detection rate", "attack packets to which RateLimit, Throttle or Drop was applied at any router (by the fast tier or by QMIX) ÷ attack packets sent. Each packet is counted once, however many routers act on it. Reroute filters nothing and does not count.", "higher"],
    ["False-positive rate (FPR)", "legit packets to which RateLimit, Throttle or Drop was applied ÷ legit packets sent", "lower"],
    ["Attack reaching target", "attack packets delivered to the target ÷ attack packets sent", "lower"],
    ["Legit survival", "legit delivery ratio during the attack ÷ legit delivery ratio before it (capped at 1)", "higher"],
    ["Legit delivered", "legit bytes delivered ÷ legit bytes sent over the whole episode", "higher"],
    ["Fast-tier detection time (MTTD)", "time from attack start to the first fast-tier trigger", "lower"],
    ["MARL response time", "time from attack start to the first 100 ms step in which a QMIX action mitigated attack packets", "lower"],
    ["Episode reward", "sum of the 200 step rewards", "higher"]], [2.2, 5.2, 0.9]),
  Cap("Table 0. Evaluation metrics. Detection, attack reaching target and survival are averaged over attack episodes only; FPR and legit delivered over all episodes."),
  P("Detection rate and attack reaching the target measure different things: a mitigated packet is not always dropped (Throttle keeps 10 % of a suspicious flow and RateLimit 50 %), so a policy can detect 91 % of attack packets and still let 16 % through. Because detection is counted per packet, a defence that reacts late is penalised: packets sent before it reacts count as missed."));

// ------------------------------------------------------------------ 2
add(H1("2. Training"),
  ...Img(`${F}/fig01_training_reward.png`, 560, "Figure 1. Episode reward during training (25-episode moving mean) for the three models."),
  Tbl(["Model", "Training seed", "Mean reward, episodes 501–600", "Reroute share, last 100 episodes"], [
    ["1", "1", "159.7", "1.7 %"], ["2", "2", "159.9", "2.3 %"], ["3", "3", "154.1", "1.3 %"]], [1, 1.2, 2.6, 2.6], { numeric: true }),
  Cap("Table 1. End of training."),
  P("**What it shows.** All three runs follow almost the same curve: reward rises from about −100 to about 155–160 and levels off once exploration reaches its floor (ε = 0.05 at episode 360). The final levels differ by only about 6 reward points."),
  P("**Why.** Early reward is very negative because exploration picks random actions: Drop, Throttle and RateLimit at routers with nothing wrong cost 4× and damage legit traffic. As ε falls, the agents learn that Allow is right almost everywhere and that mitigation pays only at the few routers carrying a flood. The curves agree because the reward gives the same lesson regardless of the random start; after episode 360 the remaining variation comes from the random scenarios, not from learning."),
  ...Img(`${F}/fig02_training_actions.png`, 470, "Figure 2. Share of each action during training (model 1)."),
  P("**What it shows.** The action mix moves from roughly uniform exploration to about 93 % Allow, with Throttle, RateLimit and Reroute each a few percent and Drop almost never."),
  P("**Why.** In any 100 ms step most of the 14 routers carry only legit traffic, so Allow is correct for them. A flood touches only the routers on its path, and a flash crowd only one link. Drop is rarely needed because Throttle (keep 10 %) already brings most floods under the 5 % allowance at lower cost. The policy did not collapse to Drop, the problem of the first version of the system."));

// ------------------------------------------------------------------ 3
add(H1("3. Main result: SHIELD against the baselines"),
  ...Img(`${F}/fig03_main_comparison.png`, 640, "Figure 3. Detection, legit survival, attack reaching the target and false-positive rate (attack episodes; FPR over all episodes)."),
  Tbl(["Policy", "Reward", "Detection", "FPR", "Survival", "Legit delivered", "Attack reaching target"], [
    ["No defence", "143.6 ± 6.3", "0.011", "0.002", "0.920", "0.938", "0.907"],
    ["Static rate-limit", "70.0 ± 6.6", "0.997", "0.123", "0.883", "0.907", "0.273"],
    ["Rule-based", "174.1 ± 7.5", "0.779", "0.040", "0.930", "0.945", "0.280"],
    ["SHIELD model 1", "182.7 ± 4.7", "0.907", "0.011", "0.939", "0.953", "0.171"],
    ["SHIELD model 2", "181.5 ± 4.1", "0.891", "0.014", "0.961", "0.972", "0.184"],
    ["SHIELD model 3", "174.0 ± 5.5", "0.945", "0.031", "0.939", "0.952", "0.137"],
    ["**SHIELD (3 models)**", "**179.4 ± 4.7**", "**0.914 ± 0.028**", "**0.019 ± 0.011**", "**0.946 ± 0.013**", "**0.959 ± 0.011**", "**0.164 ± 0.025**"]],
    [2.1, 1.3, 1.3, 1.1, 1.1, 1.2, 1.4], { numeric: true, highlight: [6] }),
  Cap("Table 2. Main evaluation (seeds.txt). Mean over 5 evaluation seeds; ± is the standard deviation across seeds, and for the last row across the three models."),
  ...Img(`${F}/fig04_reward.png`, 430, "Figure 4. Mean episode reward."),
  H3("What it shows"),
  B("SHIELD stops the most attack traffic: on average 16 % of attack packets still reach the target, against 91 % with no defence and 27–28 % with the static and rule-based defences."),
  B("It does this while protecting legit users better than any other policy: the highest legit survival (94.6 %) and delivery (95.9 %), and a false-positive rate of 1.9 %, half the rule-based baseline's and one-sixth of static rate-limiting's."),
  B("It has the highest reward; the three models are close to each other (174–183)."),
  H3("Why each policy behaves as it does"),
  B("**No defence** lets 91 % of the flood through. Its 1 % detection is the fast tier: it reacts in the first ~100 ms of an attack, but nothing follows it, so the fast tier alone is not a defence. Legit survival is still 92 % because most floods are smaller than the links they cross; the damage shows up as attack load at the victim (the reward term), not mainly as lost legit packets."),
  B("**Static rate-limiting** touches every suspicious flow at every router all the time, so detection is almost 100 %, but it also cuts legit flows that briefly look suspicious (FPR 12 %, the worst), and halving a flood still lets 27 % through. Its reward is the lowest of all because it pays action costs at 14 routers on every step, including when nothing is wrong."),
  B("**Rule-based** reacts only when the anomaly score is high, so it costs little in quiet periods, but it has one fixed response whatever the attack size (Throttle, or Reroute when a queue is congested) and reacts later (median 183 ms). It misses weak floods that stay under its trigger (detection 78 %)."),
  B("**SHIELD** learned to match the response to the situation: RateLimit for weak floods, Throttle for medium and strong ones, Reroute for congested links, Allow everywhere else (Section 7). Because it acts only on suspicious flows at the routers on the attack path, it removes more attack traffic than static rate-limiting while hurting far fewer legit packets."),
  H2("3.1 Statistical significance"),
  Tbl(["Comparison (150 paired episodes)", "Mean reward difference", "SHIELD better in", "Wilcoxon p"], [
    ["Model 1 vs no defence", "+39.1", "125/150", "1.3 × 10⁻²²"],
    ["Model 1 vs static rate-limit", "+112.7", "150/150", "2.3 × 10⁻²⁶"],
    ["Model 1 vs rule-based", "+8.6", "109/150", "2.7 × 10⁻¹³"],
    ["Model 2 vs no defence", "+37.9", "124/150", "6.4 × 10⁻¹⁹"],
    ["Model 2 vs static rate-limit", "+111.5", "148/150", "2.5 × 10⁻²⁶"],
    ["Model 2 vs rule-based", "+7.4", "102/150", "5.7 × 10⁻¹¹"],
    ["Model 3 vs no defence", "+30.4", "102/150", "4.7 × 10⁻¹¹"],
    ["Model 3 vs static rate-limit", "+104.0", "150/150", "2.3 × 10⁻²⁶"],
    ["Model 3 vs rule-based", "−0.1", "47/150", "1.4 × 10⁻³ (rule-based better more often)"]],
    [3, 2, 1.6, 2.6]),
  Cap("Table 3. Paired Wilcoxon signed-rank tests on episode reward."),
  P("All three models beat no defence and static rate-limiting with overwhelming significance. Models 1 and 2 also beat the rule-based baseline significantly. **Model 3 only ties the rule-based baseline on reward** (difference −0.1 per episode), even though it has the best detection (94.5 %) and lets the least attack through (13.7 %). The reason is visible in its action mix: model 3 uses RateLimit in 10.8 % of all decisions, against 0.9 % and 2.1 % for models 1 and 2, including in episodes with no attack (FPR 1.4 % and reward 185 in no-attack episodes, against 193–196 for models 1 and 2). It learned a more trigger-happy habit, which costs action penalties and a little legit traffic. This is exactly why several models are reported: the method works in every run, but how cautious the learned policy is varies between runs."));

// ------------------------------------------------------------------ 4
add(H1("4. Proposal expected outcomes"),
  Tbl(["Expected outcome (proposal)", "Target", "Result (3 models)", "Status"], [
    ["Detection rate", "> 88 %", "91.4 % (worst model 89.1 %, best 94.5 %)", "met by every model"],
    ["Legit traffic survival", "> 78 %", "94.6 % (93.9–96.1 %)", "met by every model"],
    ["Sub-second detection", "< 1 s", "fast tier median 18 ms; first MARL mitigation median 163 ms", "met"],
    ["Explanation latency", "≤ 2 s", "median 16 ms, 95th percentile 21 ms", "met"],
    ["Communication overhead", "< 1 % of link capacity", "0.003 % on the slowest link", "met"],
    ["Mitigation by throttling, rate limiting and rerouting", "—", "all used, each in its own situation (Sections 7, 9)", "met"]],
    [2.6, 1.3, 3.4, 1.6]),
  Cap("Table 4. Expected outcomes of the proposal against the measured results."));

// ------------------------------------------------------------------ 5
add(H1("5. Attack types, including the unseen ICMP flood"),
  ...Img(`${F}/fig05_per_attack_type.png`, 600, "Figure 5. Attack reaching the target and legit survival per attack type."),
  Tbl(["Attack", "Policy", "Detection", "Attack reaching", "Survival", "FPR"], [
    ["UDP", "No defence", "0.015", "0.923", "0.950", "0.002"], ["UDP", "Rule-based", "0.751", "0.288", "0.963", "0.022"], ["UDP", "SHIELD", "0.884", "0.210", "0.967", "0.012"],
    ["TCP SYN", "No defence", "0.009", "0.963", "0.910", "0.001"], ["TCP SYN", "Rule-based", "0.724", "0.342", "0.900", "0.066"], ["TCP SYN", "SHIELD", "0.970", "0.124", "0.934", "0.022"],
    ["ICMP (unseen)", "No defence", "0.009", "0.839", "0.894", "0.002"], ["ICMP (unseen)", "Rule-based", "0.860", "0.213", "0.920", "0.040"], ["ICMP (unseen)", "SHIELD", "0.898", "0.149", "0.934", "0.027"]],
    [1.6, 1.6, 1.2, 1.4, 1.1, 1], { numeric: true, highlight: [2, 5, 8] }),
  Cap("Table 5. Results by attack type (attack episodes, 3 models pooled)."),
  P("**What it shows.** SHIELD is the best defence against all three floods, and against the ICMP flood, which it never saw in training, it still detects 90 % of attack packets and lets only 15 % through."),
  P("**Why it generalises.** The agents never see the protocol of a packet. They see label-free symptoms: a new flow appearing, a surge above the router's baseline, traffic concentrating in few flows, suspicious load relative to the path capacity. A large-packet ICMP flood produces the same symptoms as a UDP flood, so the learned policy applies unchanged. This is a direct benefit of the label-free design: a signature-based detector would need a new signature for each attack type."),
  P("**Why the attacks differ.** TCP SYN packets are tiny (40 B), so the SYN flood barely loads the links; it is detected by its packet rate and flow behaviour, and SHIELD removes it best (12 % reaching). UDP and ICMP floods are volumetric and congest the links they cross, which lowers legit survival without defence (89–95 %); the ICMP flood also causes reverse traffic because the target answers every echo request."));

// ------------------------------------------------------------------ 6
add(H1("6. Response time: the two tiers"),
  ...Img(`${F}/fig06_detection_time.png`, 600, "Figure 6. Time from attack start to the first fast-tier detection and to the first QMIX mitigation (SHIELD, attack episodes)."),
  P("**What it shows.** The fast tier detects an attack within a median of **18 ms** (90 % within 25 ms). The learned tier mitigates attack packets within a median of **163 ms** (90 % within 210 ms). Both are far below the proposal's sub-second target."),
  P("**Why.** The fast tier checks every 10 ms and needs two consecutive anomalous samples: 10–20 ms plus the time for the flood to build up. QMIX decides every 100 ms, and attack packets must first become suspicious (a new flow above 10 % of the router's traffic), so its first mitigation lands one or two decision steps after the attack starts. The two tiers complement each other: the fast tier covers the first 100–200 ms with a cautious 50 % rate limit, after which QMIX chooses the right response. The few late cases are weak or ramp-up floods that take longer to rise above the baseline."));

// ------------------------------------------------------------------ 7
add(H1("7. How the learned policy uses its actions"),
  Tbl(["Policy", "Allow", "RateLimit", "Throttle", "Drop", "Reroute"], [
    ["SHIELD model 1", "95.96 %", "0.94 %", "2.62 %", "0.02 %", "0.46 %"],
    ["SHIELD model 2", "94.34 %", "2.14 %", "2.01 %", "0.34 %", "1.17 %"],
    ["SHIELD model 3", "85.73 %", "10.82 %", "2.72 %", "0.13 %", "0.60 %"],
    ["Rule-based", "96.33 %", "0", "3.48 %", "0", "0.18 %"]], [2, 1.2, 1.2, 1.2, 1, 1.2], { numeric: true }),
  Cap("Table 6. Share of all agent decisions in the main evaluation."),
  P("Throttle is the main weapon, RateLimit handles weak floods, Reroute appears only in flash crowds (Section 9), and Drop is almost never needed. A low share of non-Allow actions is the desired behaviour: in any step only the few routers on an attack path should act."),
  Tbl(["Intensity", "No defence", "Rule-based", "SHIELD"], [
    ["10–25 %", "0.933", "0.374", "0.198"], ["25–50 %", "0.932", "0.248", "0.150"], ["50–100 %", "0.835", "0.168", "0.127"]],
    [2, 2, 2, 2], { numeric: true }),
  Cap("Table 7. Attack reaching the target by attack intensity (main evaluation)."),
  P("Weak floods are the hardest for both defences, because a weak flood barely raises the router's anomaly score; SHIELD still stops 80 % of them, the rule-based baseline only 63 %."));

// ------------------------------------------------------------------ 8
add(H1("8. Adaptive attackers (pulsing and ramp-up)"),
  ...Img(`${F}/fig09_adaptive.png`, 640, "Figure 7. Constant, pulsing and ramp-up floods (20 attack episodes each, UDP/SYN/ICMP mixed). SHIELD = mean of 3 models."),
  Tbl(["Pattern", "Policy", "Reward", "Detection", "Attack reaching", "Fast-tier detection (ms)"], [
    ["Constant", "No defence", "132.7", "0.017", "0.951", "20.7"], ["Constant", "Rule-based", "187.6", "0.802", "0.278", "20.7"], ["Constant", "SHIELD", "183.9", "0.920", "0.156", "21.3"],
    ["Pulsing", "No defence", "174.4", "0.144", "0.870", "20.7"], ["Pulsing", "Rule-based", "187.5", "0.716", "0.374", "20.7"], ["Pulsing", "SHIELD", "188.3", "0.889", "0.204", "21.3"],
    ["Ramp-up", "No defence", "166.4", "0.009", "0.964", "335"], ["Ramp-up", "Rule-based", "183.2", "0.532", "0.513", "335"], ["Ramp-up", "SHIELD", "187.1", "0.860", "0.238", "367"]],
    [1.3, 1.6, 1, 1.2, 1.4, 1.9], { numeric: true, highlight: [2, 5, 8] }),
  Cap("Table 8. Adaptive-attacker test (adaptive.txt). False-positive rate was 0 for every policy (no flash crowds in this test)."),
  P("**What it shows.** Changing the timing of the flood does not defeat SHIELD. Against pulsing floods it still detects 89 % and lets 20 % through; against ramp-up floods 86 % and 24 %. The rule-based baseline degrades much more: against a ramp-up flood half the attack (51 %) reaches the target."),
  P("**Why pulsing is handled.** Each burst starts a fresh surge of new, high-rate flows; the suspicious-flow test and the anomaly score react to each burst within one decision step, and the defence is reapplied every time. The silent phases simply produce nothing to block. A pulsing flood also delivers less attack traffic in total, which is why every policy's reward is higher than against a constant flood."),
  P("**Why ramp-up is the hardest.** The ramp starts at 5 % of the full rate, close to normal traffic, so the anomaly score rises slowly; the fast tier fires only after about 335 ms instead of 20 ms. The baseline is frozen after the warm-up, so the ramp cannot drag 'normal' upwards; once the flood is large enough to be a surging flow, SHIELD treats it like any other flood. The rule-based policy depends on one anomaly threshold and reacts late and less; SHIELD combines several signals (severity relative to the path, flow concentration, link utilisation) and reacts earlier."),
  P("**Honest note:** against a constant flood the rule-based baseline's reward (187.6) is slightly higher than SHIELD's mean (183.9) in this 20-episode set, because model 3's extra rate limiting costs reward; models 1 and 2 (186.9, 185.4) are level with it while letting much less attack through."));

// ------------------------------------------------------------------ 9
add(H1("9. Flash crowds and false positives"),
  Tbl(["Policy", "Legit delivered", "False-positive rate", "Reward"], [
    ["No defence", "0.786", "0.006", "140.7"], ["Static rate-limit", "0.659", "0.462", "40.7"], ["Rule-based", "0.799", "0.151", "147.9"],
    ["SHIELD model 1", "0.838", "0.041", "169.4"], ["SHIELD model 2", "0.908", "0.053", "168.0"], ["SHIELD model 3", "0.828", "0.117", "153.0"]],
    [2.4, 1.8, 1.8, 1.4], { numeric: true }),
  Cap("Table 9. Episodes with a legit flash crowd (40 per policy, main evaluation)."),
  P("**What it shows.** A flash crowd is a sudden legit surge that looks like an attack. Static rate-limiting treats it as one and cuts 46 % of legit packets; the rule-based baseline cuts 15 %. SHIELD keeps FPR at 4–5 % (models 1–2) and delivers **more** legit traffic than doing nothing (84–91 % against 79 %)."),
  P("**Why SHIELD can beat doing nothing.** Without defence the flash crowd overloads one narrow link and queues overflow. SHIELD reroutes part of the traffic at the congested router over a wider detour, so more legit packets arrive than the overloaded link could carry (Section 10). Filtering would only make things worse, and the reward's collateral-damage term taught the agents that. Model 3 again filters more (FPR 11.7 %), consistent with its rate-limiting habit.")) ;

// ------------------------------------------------------------------ 10
add(H1("10. Does Reroute work? (ablation)"),
  ...Img(`${F}/fig10_reroute_ablation.png`, 600, `Figure 8. Reroute ablation on ${ABL.n} flash-crowd-heavy episodes: the same model with and without Reroute, same scenarios.`),
  Tbl(["Policy (flash-heavy set)", "Reward", "Legit delivered during flash", "FPR", "Legit survival in attacks"], ABL.rows, [2.6, 1.2, 2, 1, 1.8], { numeric: true, highlight: [2] }),
  Cap("Table 10. Reroute ablation (reroute_ablation.txt): model 1 with Reroute, the same model with Reroute masked out, and no defence."),
  P(`**What it shows.** Removing Reroute from the same trained model costs ${ABL.diff} reward per episode (paired t = ${ABL.t}, better in ${ABL.better}/${ABL.n} episodes) and lowers legit delivery during flash crowds from ${ABL.fl_a} to ${ABL.fl_b}, while FPR rises from ${ABL.fpr_a} to ${ABL.fpr_b}. In the normal scenario mix, where flash crowds are rarer, the difference is ${ABL.mixed_diff} per episode.`),
  P(`**Packet-level proof.** While a router's Reroute was in force, **${ABL.normal_pkts} legit packets** used its normal link to the target and **${ABL.detour_pkts}** used the detour link: the routes really changed and packets really followed them to the target.`),
  P("**Why.** During a flash crowd the problem is a link that is too small for legit demand, not malicious traffic. Without Reroute the agents can only filter, which throws away real users' packets (high FPR). With Reroute the router upstream of the congested link moves traffic to a path with spare capacity. QMIX rerouted only in episodes that contained a flash crowd (40 of 40 rerouting episodes across both test sets) and never in an attack-only episode, which is correct: rerouting moves a flood instead of removing it. The cost is visible too: when a flash crowd and an attack coincide, the policy without Reroute filters harder and lets slightly less attack through (23.6 % against 28.2 % reaching the target), but it pays for that with three times the false positives. This also explains why Reroute accounts for only about 1–2 % of decisions: it is needed only at one or two routers, during a few seconds of some episodes."));

// ------------------------------------------------------------------ 11
add(H1("11. Sensitivity analysis"),
  ...Img(`${F}/fig07_sensitivity_intensity.png`, 600, "Figure 9. Attack reaching the target and reward against attack intensity (10 attack episodes per level, model 1)."),
  ...Img(`${F}/fig08_sensitivity_other.png`, 620, "Figure 10. Reward against link capacity, background load and attack type."),
  Tbl(["Factor", "Level", "No defence", "Rule-based", "SHIELD"], [
    ["Intensity", "10 %", "0.994", "0.550", "0.114"], ["Intensity", "50 %", "0.919", "0.103", "0.060"], ["Intensity", "100 %", "0.854", "0.078", "0.033"],
    ["Link capacity", "×0.5", "0.904", "0.362", "0.089"], ["Link capacity", "×2", "0.903", "0.362", "0.098"],
    ["Background load", "×0.5", "0.905", "0.073", "0.066"], ["Background load", "×2", "0.900", "0.582", "0.076"],
    ["Attack type", "TCP SYN", "0.994", "0.371", "0.061"], ["Attack type", "ICMP", "0.857", "0.178", "0.059"]],
    [2, 1.3, 1.5, 1.5, 1.5], { numeric: true }),
  Cap("Table 11. Attack traffic reaching the target in the sensitivity analysis (sensitivity.txt). SHIELD lets the least attack traffic through at every level."),
  P("**What it shows.** SHIELD lets the least attack traffic through at every level of every factor. It also has the highest reward at every level except 50 % intensity, where the rule-based baseline is slightly higher (190.6 against 188.9). The most informative factor is intensity: no defence suffers more as the flood grows (reward falls from 189 to 48); the rule-based baseline is weak against small floods (55 % of a 10 % flood reaches the target) because they do not cross its anomaly threshold; SHIELD lets through only 3–11 % at every intensity. Doubling background traffic makes the rule-based baseline much worse (58 % reaching), because heavier normal traffic hides the attack in its single anomaly score, while SHIELD is unaffected."),
  P("**Why link capacity barely matters.** Attack intensity is defined relative to the target's last link, so scaling all links scales the attack too; the situation the agents see is the same, and their features (utilisation, severity relative to path capacity) are normalised. This is evidence that the learned policy is not tied to the exact link speeds of training."));

// ------------------------------------------------------------------ 12
add(H1("12. Explainability"),
  ...Img(`${F}/fig11_shap_heatmap.png`, 470, "Figure 11. Mean |SHAP value| of each feature for each action (model 1, 3,384 explained decisions)."),
  B("**Throttle** is explained mainly by the anomaly z-score (61 % of the attribution) and suspicious load towards the target (16 %): the agent throttles when its traffic is far above its own baseline and the surplus heads for the victim."),
  B("**RateLimit** uses the same two features but with lower values (32 % and 24 %): a smaller deviation gives a milder response."),
  B("**Reroute** is explained by the router's own reroute state (27 %), suspicious load (18 %) and detour capacity (10 %): keep a reroute once in place, and reroute only when a wide detour exists."),
  B("**Allow** depends on flow concentration, distance to the target and detour capacity: routers far from the target or with normal traffic mix stay passive."),
  P("These explanations match the design: each action is driven by the features that should matter for it, which is evidence that the policy learned sensible reasons rather than shortcuts. Drop was never chosen in the 20 analysis episodes, so it has no column. The Shapley values are exact (all 4,096 feature coalitions; additivity error below 10⁻⁶) and take a median of **16 ms** (95th percentile 21 ms) on a laptop CPU, far below the 2 s requirement, which is why the dashboard can explain decisions live."));

// ------------------------------------------------------------------ 13
add(H1("13. Communication overhead and attack-traffic validation"),
  P("**Overhead.** Each router sends its neighbours an 8-byte message (queue level and arrival rate) plus 30 bytes of headers every 100 ms: 3,040 bit/s per link direction. On the slowest link (100 Mbps) this is **0.003 %** of capacity; over the whole network, 128 kbit/s or 0.0005 % of total capacity, far below the 1 % target. Coordination is practically free, so the decentralised design scales. (This is computed: inside the simulator neighbour values are read directly.)"),
  P("**Attack traffic.** Packet captures of each flood (`evaluation/results/pcap/`) decode as UDP datagrams of 1,500 B, TCP segments with only the SYN flag set (40 B), and ICMP Echo Requests of 1,028 B, all with valid checksums. The target's network stack answers SYNs with RST and pings with Echo Replies, confirming that the generated packets are processed as the protocols they claim to be."));

// ------------------------------------------------------------------ 14
add(H1("14. Discussion and limitations"),
  H2("Strengths"),
  B("Best detection–false-positive trade-off of all policies: 91 % detection at 1.9 % FPR, against 78 % at 4.0 % (rule-based) and 100 % at 12 % (static)."),
  B("Generalises to an attack type (ICMP) and to attack timings (pulsing, ramp-up) never seen in training, thanks to label-free behavioural features."),
  B("Repeatable: three independently trained models all meet the proposal's targets."),
  B("Reroute is learned and used only where it helps, with packet-level evidence."),
  B("Every decision is explainable in about 16 ms."),
  H2("Weaknesses and threats to validity"),
  B("Training stability: one of three models (model 3) learned an over-active rate-limiting habit and only ties the rule-based baseline on reward. Longer training, a lower learning rate or selecting the checkpoint on a validation set would likely help."),
  B("Single-entry attacks: every flood enters at one router from one host. Distributed multi-entry attacks are the most important missing test."),
  B("Synthetic traffic: packets follow real tools, but traffic timing is generated; no replay of a dataset such as CIC-DDoS2019."),
  B("Simplified victim: SYN-flood state exhaustion at the server is not modelled; damage is measured on links and queues."),
  B("Baselines: no labelled or published learning baseline (e.g. MAPPO or independent DQN) was implemented."),
  B("One 14-node topology; FIFO drop-tail queues only."),
  B("The rule-based baseline was designed by us using the same features; a stronger hand-tuned rule might narrow the gap."));

// ------------------------------------------------------------------ 15
add(H1("15. Draft conclusion"),
  P("This project developed SHIELD, a decentralised, label-free and explainable DDoS defence in which every router of the NSFNET backbone is an agent trained with QMIX. Each router learns its own normal behaviour, observes 12 label-free features, and chooses every 100 ms between allowing, rate-limiting, throttling or dropping suspicious flows and rerouting traffic, backed by a rule-based fast tier that reacts within milliseconds."),
  P("Across three independently trained models and 150 paired evaluation episodes per policy, SHIELD detected 91.4 % of attack traffic with a false-positive rate of 1.9 %, preserved 94.6 % of legitimate traffic during attacks and let only 16 % of attack traffic reach its target, compared with 91 % without defence and 28 % for a rule-based defence. All three models met the proposal's targets of more than 88 % detection and more than 78 % legitimate-traffic survival, and the improvement over no defence and static rate-limiting was significant (Wilcoxon p < 10⁻¹⁰). The first detection came after a median of 18 ms and the first learned mitigation after 163 ms."),
  P("The learned policy generalised to an ICMP flood and to pulsing and ramp-up floods that were never seen in training, because it reacts to behaviour (new and surging flows, deviation from the router's own baseline, load relative to path capacity) rather than to signatures. An ablation showed that the agents learned to use rerouting during legitimate flash crowds, increasing legitimate delivery instead of filtering real users, with packet traces confirming that traffic followed the new routes. Exact SHAP explanations showed that each action is driven by the features that should drive it, and were computed in about 16 ms, fast enough to explain every decision live."),
  P("The main limitations are single-entry attacks, synthetic traffic, a single topology, and variation between training runs: one of three models learned an over-active rate-limiting habit and only matched the rule-based baseline. Future work should evaluate distributed multi-entry and adaptive attacks at larger scale, use traffic derived from datasets such as CIC-DDoS2019, compare against published learning baselines such as MAPPO, and stabilise training, for example through checkpoint selection on a validation set."));

build("SHIELD: Results",
  "Results and conclusion material for the report: three trained QMIX models against baselines, adaptive attackers, sensitivity, Reroute ablation, explainability and overhead, with the explanation of each result.",
  c, out);
