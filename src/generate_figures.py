import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

# ---------- Figure 1: architecture ----------
fig, ax = plt.subplots(figsize=(13, 6.6)); ax.set_xlim(0,13); ax.set_ylim(0,6.6); ax.axis('off')
cols = [('1. Data sources',['Network flows\n(NetFlow / Zeek)','Endpoint EDR\n(process, file)','Auth & IAM logs\n(AD, SSO, VPN)','Email gateway\n& web proxy','DNS & cloud\naudit logs'],'#dbe9f6'),
        ('2. Ingestion',['Collectors &\nagents','Kafka message\nbus','Parsing &\nnormalisation\n(ECS schema)'],'#e4f2e0'),
        ('3. Storage &\nfeatures',['Data lake\n(raw, 12 months)','Stream features\n(sliding windows)','Feature store\n(online + batch)'],'#fdf1d6'),
        ('4. Detection\nmodels',['Rules &\nthreat intel (IOC)','Supervised:\nRandom Forest / GBM','Unsupervised:\nIsolation Forest,\nautoencoder','Sequence / UEBA:\nLSTM baselines'],'#f9e0e0'),
        ('5. Alerting',['Risk scoring &\ncorrelation\n(ATT&CK mapping)','XAI engine\n(SHAP reasons)','Alert triage\nqueue / SIEM'],'#ece3f5'),
        ('6. Response',['SOAR playbooks','Isolate host,\ndisable account,\nblock IP / URL','Analyst approval\n+ ticketing'],'#d9f0ee')]
x0=0.15; w=2.0; gap=0.13
for i,(t,items,c) in enumerate(cols):
    x=x0+i*(w+gap)
    ax.add_patch(FancyBboxPatch((x,0.95),w,5.05,boxstyle='round,pad=0.02,rounding_size=0.08',fc=c,ec='#555',lw=1))
    ax.text(x+w/2,5.6,t,ha='center',va='center',fontsize=10.5,fontweight='bold')
    n=len(items); top=5.15; h=0.78; sp=(5.15-1.15-h*n)/(max(n-1,1))
    sp=min(sp,0.18)
    for j,it in enumerate(items):
        y=top-(j+1)*h-j*sp
        ax.add_patch(FancyBboxPatch((x+0.12,y),w-0.24,h,boxstyle='round,pad=0.01,rounding_size=0.06',fc='white',ec='#888',lw=0.8))
        ax.text(x+w/2,y+h/2,it,ha='center',va='center',fontsize=7.6)
    if i<len(cols)-1:
        ax.add_patch(FancyArrowPatch((x+w,3.5),(x+w+gap+0.0,3.5),arrowstyle='-|>',mutation_scale=12,color='#333',lw=1.5))
ax.add_patch(FancyBboxPatch((0.15,0.1),12.6,0.65,boxstyle='round,pad=0.02,rounding_size=0.08',fc='#eeeeee',ec='#555',lw=1))
ax.text(6.45,0.43,'MLOps & governance layer: drift monitoring (PSI) | scheduled retraining | adversarial robustness tests | model registry & audit log | analyst feedback loop',ha='center',va='center',fontsize=8.6,fontweight='bold')
ax.annotate('',xy=(0.9,0.78),xytext=(12.2,0.95),arrowprops=dict(arrowstyle='-|>',color='#c0392b',lw=1.4,connectionstyle='arc3,rad=0.0'))
ax.text(6.45,6.35,'Figure 1: End-to-end AI-based threat detection and prevention pipeline',ha='center',fontsize=11,fontweight='bold')
plt.savefig('../figures/arch.png',dpi=170,bbox_inches='tight'); plt.close()

# ---------- Figure 2: SHAP-style waterfall (illustrative) ----------
feats=['Baseline (average host)','Outbound data volume vs own baseline','Rare external IP (never seen in 90 days)','Failed SMB logins across 14 hosts / 10 min','High-entropy file writes & renames','Activity at 03:10 (outside work hours)','Connection via approved corporate VPN','Fully patched OS']
vals=[0.10,0.30,0.22,0.17,0.14,0.07,-0.05,-0.02]
fig,ax=plt.subplots(figsize=(9,4.4)); cum=0
for i,(f,v) in enumerate(zip(feats,vals)):
    if i==0: ax.barh(i,v,color='#888'); cum=v; ax.text(v+0.01,i,f'{v:.2f}',va='center',fontsize=8)
    else:
        ax.barh(i,v,left=cum,color='#d9534f' if v>0 else '#3b7dd8'); ax.text(max(cum,cum+v)+0.01,i,f'{v:+.2f}',va='center',fontsize=8); cum+=v
ax.set_yticks(range(len(feats))); ax.set_yticklabels(feats,fontsize=8); ax.invert_yaxis()
ax.axvline(cum,color='k',ls='--',lw=1); ax.text(cum,len(feats)-0.4,f' Final risk score = {cum:.2f}',fontsize=9,fontweight='bold',va='bottom')
ax.set_xlim(0,1.15); ax.set_xlabel('Contribution to risk score (red = raises risk, blue = lowers risk)')
ax.set_title('Figure 3: Explanation of one alert (host FIN-PC-042) - illustrative values',fontsize=10.5,fontweight='bold')
plt.tight_layout(); plt.savefig('../figures/shap.png',dpi=170); plt.close()

# ---------- Figure 3: response tiers ----------
fig,ax=plt.subplots(figsize=(9,2.6)); ax.axis('off'); ax.set_xlim(0,9); ax.set_ylim(0,2.6)
tiers=[('Risk < 0.50','Log only,\nkept for threat hunting','#e4f2e0'),('0.50 - 0.80','Alert to analyst queue\nwith explanation','#fdf1d6'),('> 0.80 and\nhigh-confidence class','Automatic containment\n(isolate host / disable account),\nanalyst notified, 1-click rollback','#f9e0e0')]
for i,(a,b,c) in enumerate(tiers):
    x=0.1+i*2.95; ax.add_patch(FancyBboxPatch((x,0.2),2.8,1.7,boxstyle='round,pad=0.02,rounding_size=0.1',fc=c,ec='#555'))
    ax.text(x+1.4,1.5,a,ha='center',va='center',fontsize=10,fontweight='bold'); ax.text(x+1.4,0.8,b,ha='center',va='center',fontsize=8.8)
ax.text(4.5,2.35,'Figure 2: Risk-score-based response tiers (human in the loop for medium risk)',ha='center',fontsize=10.5,fontweight='bold')
plt.savefig('../figures/tiers.png',dpi=170,bbox_inches='tight'); plt.close()
