import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  ShieldCheck,
  X,
} from 'lucide-react';
import { formatErrorMessage } from '../../api/client';
import type { KeyBundleDTO } from '../../api/types';
import { useAuthStore } from '../../stores/useAuthStore';
import { useChatStore } from '../../stores/useChatStore';
import { toast } from '../../stores/useToastStore';
import { copyToClipboard } from '../../utils/format';

interface SafetyNumberModalProps {
  peerId: string;
  peerName: string;
  onClose: () => void;
}

export function SafetyNumberModal({
  peerId,
  peerName,
  onClose,
}: SafetyNumberModalProps) {
  const localIdentity = useAuthStore((s) => s.localIdentity);
  const computeSafetyNumberForPeer = useChatStore(
    (s) => s.computeSafetyNumberForPeer
  );
  const keyChanged = useChatStore((s) => Boolean(s.keyChangedAlerts[peerId]));
  const dismissKeyChangedAlert = useChatStore((s) => s.dismissKeyChangedAlert);

  const [safetyNumber, setSafetyNumber] = useState<string | null>(null);
  const [peerBundle, setPeerBundle] = useState<KeyBundleDTO | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    computeSafetyNumberForPeer(peerId)
      .then((res) => {
        if (!active) return;
        setSafetyNumber(res.safetyNumber);
        setPeerBundle(res.peerBundle);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(formatErrorMessage(err, '计算安全指纹失败'));
        setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [peerId, computeSafetyNumberForPeer]);

  const groups = safetyNumber ? safetyNumber.split(/\s+/).filter(Boolean) : [];

  const handleCopy = async () => {
    if (!safetyNumber) return;
    const ok = await copyToClipboard(safetyNumber);
    if (ok) {
      setCopied(true);
      toast.success('安全指纹已复制');
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card modal-sm"
        role="dialog"
        aria-modal="true"
        aria-label="端到端安全指纹核验"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title-row">
            <ShieldCheck size={19} className="text-blue" />
            <h3>安全指纹</h3>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            aria-label="关闭"
          >
            <X size={18} />
          </button>
        </div>

        <div className="modal-body">
          {keyChanged && (
            <div className="warning-callout">
              <AlertTriangle size={18} />
              <div>
                <div className="warning-callout-title">对方密钥已变更</div>
                <p>请与 {peerName} 核对下方安全指纹。</p>
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  onClick={() => dismissKeyChangedAlert(peerId)}
                >
                  确认信任
                </button>
              </div>
            </div>
          )}

          <p className="helper-text">
            与 <strong>{peerName}</strong> 的端到端安全指纹（双方一致即安全）：
          </p>

          {loading ? (
            <div className="modal-loading">计算中...</div>
          ) : error ? (
            <div className="inline-error">{error}</div>
          ) : (
            <>
              <div className="safety-number-grid">
                {groups.map((chunk, idx) => (
                  <div key={idx} className="safety-chunk">
                    {chunk}
                  </div>
                ))}
              </div>

              <div className="safety-meta-list">
                <div className="security-summary-row">
                  <span className="muted-label">我的密钥版本</span>
                  <span className="badge badge-emerald">
                    v{localIdentity?.key_version ?? 1}
                  </span>
                </div>
                <div className="security-summary-row">
                  <span className="muted-label">对方密钥版本</span>
                  <span className="badge badge-blue">
                    v{peerBundle?.key_version ?? 1}
                  </span>
                </div>
              </div>

              <button
                type="button"
                className="btn btn-secondary btn-block"
                onClick={handleCopy}
              >
                {copied ? <Check size={15} /> : <Copy size={15} />}
                <span>{copied ? '已复制安全指纹' : '复制安全指纹'}</span>
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
