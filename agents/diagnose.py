"""Quick look at a checkpoint's Q-values on live observations.

    python diagnose.py [checkpoint]   (default ckpt_v3/checkpoint_final.pt)
"""
import sys
import torch, numpy as np
from tcp_env_client import TCPEnvClient
from qmix_trainer import QMIXTrainer

env = TCPEnvClient("localhost", 9999)
path = sys.argv[1] if len(sys.argv) > 1 else "ckpt_v3/checkpoint_final.pt"
ckpt = torch.load(path, map_location="cpu", weights_only=False)
tr = QMIXTrainer(allowed_actions=ckpt.get("allowed_actions"))
tr.q_network.load_state_dict(ckpt["q_network_state_dict"])
obs = env.reset(flavors=[0, 1]); allobs = [obs]
for _ in range(50):
    obs, r, d, _ = env.step([0]*14); allobs.append(obs)
    if d: break
A = np.concatenate(allobs).astype(np.float32)   # (N*14, 12)
print("min ", A.min(0).round(2)); print("max ", A.max(0).round(2))
print("mean", A.mean(0).round(2))
q = tr.q_network(torch.tensor(A[:200])).detach().numpy()
print("Q mean per action:", q.mean(0).round(3))
print("Q std across obs :", q.std(0).round(4))
print("argmax counts    :", np.bincount(q.argmax(1), minlength=5))
env.close()