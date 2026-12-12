Rebuild the two Word documents in docs/:

    cd docs/generator && npm install docx && node results.js ../SHIELD_Results.docx && node explain.js ../SHIELD_Project_Explained.docx

ablation.json holds the reroute-ablation numbers used by results.js (copied from evaluation/results/reroute_ablation.txt).
