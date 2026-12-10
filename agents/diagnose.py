import torch, numpy as np
from tcp_env_client import TCPEnvClient
from qmix_trainer import QMIXTrainer

env = TCPEnvClient("localhost", 9999)
tr = QMIXTrainer()
ckpt = torch.load("checkpoints/checkpoint_final.pt", map_location="cpu", weights_only=False)
tr.q_network.load_state_dict(ckpt["q_network_state_dict"])
obs = env.reset(flavors=[0, 1]); allobs = [obs]
for _ in range(50):
    obs, r, d, _ = env.step([0]*14); allobs.append(obs)
    if d: break
A = np.concatenate(allobs)                      # (N*14, 12)
print("min ", A.min(0).round(2)); print("max ", A.max(0).round(2))
print("mean", A.mean(0).round(2))
q = tr.q_network(torch.tensor(A[:200])).detach().numpy()
print("Q mean per action:", q.mean(0).round(3))
print("Q std across obs :", q.std(0).round(4))
print("argmax counts    :", np.bincount(q.argmax(1), minlength=5))
env.close()