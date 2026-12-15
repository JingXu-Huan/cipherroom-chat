import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';
import { useToastStore } from '../stores/useToastStore';

export function ToastContainer() {
  const toasts = useToastStore((s) => s.toasts);
  const dismiss = useToastStore((s) => s.dismiss);

  if (toasts.length === 0) return null;

  return (
    <div className="toast-container" role="region" aria-label="系统通知">
      {toasts.map((item) => {
        const Icon =
          item.level === 'success'
            ? CheckCircle2
            : item.level === 'warning'
              ? AlertTriangle
              : item.level === 'error'
                ? XCircle
                : Info;

        return (
          <div key={item.id} className={`toast toast-${item.level}`} role="alert">
            <Icon className="toast-icon" size={18} />
            <div className="toast-body">
              {item.title && <div className="toast-title">{item.title}</div>}
              <div className="toast-message">{item.message}</div>
            </div>
            <button
              type="button"
              className="toast-close"
              onClick={() => dismiss(item.id)}
              aria-label="关闭通知"
            >
              <X size={15} />
            </button>
          </div>
        );
      })}
    </div>
  );
}
