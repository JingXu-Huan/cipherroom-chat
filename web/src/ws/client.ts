import { API_ORIGIN, apiClient, isApiError } from '../api/client';
import type { WsFrame } from '../api/types';

export type WsConnectionStatus = 'disconnected' | 'connecting' | 'connected';

export interface ForceDisconnectPayload {
  reason: 'user_banned' | 'session_revoked' | string;
  detail: string;
}

type FrameListener = (frame: WsFrame) => void;
type StatusListener = (status: WsConnectionStatus) => void;
type ConnectedListener = (isReconnect: boolean) => void;
type ForceDisconnectListener = (payload: ForceDisconnectPayload) => void;

const HEARTBEAT_INTERVAL_MS = 25_000;
const PONG_TIMEOUT_MS = 55_000;
const BASE_BACKOFF_MS = 1_000;
const MAX_BACKOFF_MS = 30_000;

export class WsClient {
  private socket: WebSocket | null = null;
  private status: WsConnectionStatus = 'disconnected';
  private shouldReconnect = false;
  private retryAttempt = 0;
  private hasConnectedOnce = false;
  private connectingPromise: Promise<void> | null = null;

  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private lastActivityMs = 0;

  private frameListeners = new Set<FrameListener>();
  private statusListeners = new Set<StatusListener>();
  private connectedListeners = new Set<ConnectedListener>();
  private forceDisconnectListeners = new Set<ForceDisconnectListener>();

  private onlineBound = false;
  private handleOnline = (): void => {
    if (this.shouldReconnect && this.status === 'disconnected') {
      this.clearReconnectTimer();
      this.retryAttempt = 0;
      void this.openConnection();
    }
  };

  getStatus(): WsConnectionStatus {
    return this.status;
  }

  onFrame(listener: FrameListener): () => void {
    this.frameListeners.add(listener);
    return () => {
      this.frameListeners.delete(listener);
    };
  }

  onStatusChange(listener: StatusListener): () => void {
    this.statusListeners.add(listener);
    listener(this.status);
    return () => {
      this.statusListeners.delete(listener);
    };
  }

  onConnected(listener: ConnectedListener): () => void {
    this.connectedListeners.add(listener);
    return () => {
      this.connectedListeners.delete(listener);
    };
  }

  onForceDisconnect(listener: ForceDisconnectListener): () => void {
    this.forceDisconnectListeners.add(listener);
    return () => {
      this.forceDisconnectListeners.delete(listener);
    };
  }

  connect(): void {
    this.shouldReconnect = true;
    this.bindOnlineListener();
    if (this.status === 'connected' || this.status === 'connecting') {
      return;
    }
    this.clearReconnectTimer();
    void this.openConnection();
  }

  disconnect(): void {
    this.shouldReconnect = false;
    this.hasConnectedOnce = false;
    this.retryAttempt = 0;
    this.clearReconnectTimer();
    this.stopHeartbeat();
    this.unbindOnlineListener();

    if (this.socket) {
      const sock = this.socket;
      this.socket = null;
      sock.onopen = null;
      sock.onmessage = null;
      sock.onerror = null;
      sock.onclose = null;
      if (
        sock.readyState === WebSocket.OPEN ||
        sock.readyState === WebSocket.CONNECTING
      ) {
        sock.close(1000, 'client_disconnect');
      }
    }
    this.setStatus('disconnected');
  }

  sendReadAck(conversationId: string, lastReadSeq: number): boolean {
    return this.sendFrame('read.ack', {
      conversation_id: conversationId,
      last_read_seq: lastReadSeq,
    });
  }

  private sendFrame(type: string, payload: Record<string, unknown>): boolean {
    if (!this.socket || this.socket.readyState !== WebSocket.OPEN) {
      return false;
    }
    try {
      const frame: WsFrame = {
        type,
        ts: Date.now(),
        payload,
      };
      this.socket.send(JSON.stringify(frame));
      return true;
    } catch {
      return false;
    }
  }

  private async openConnection(): Promise<void> {
    if (!this.shouldReconnect) return;
    if (this.connectingPromise) return this.connectingPromise;

    this.connectingPromise = (async () => {
      this.setStatus('connecting');
      let ticket: string;
      try {
        const res = await apiClient.getWsTicket();
        ticket = res.ticket;
      } catch (err: unknown) {
        this.setStatus('disconnected');
        if (isApiError(err)) {
          if (err.code === 'USER_BANNED') {
            this.triggerForceDisconnect({
              reason: 'user_banned',
              detail: err.message,
            });
            return;
          }
          if (err.code === 'UNAUTHORIZED') {
            this.triggerForceDisconnect({
              reason: 'session_revoked',
              detail: err.message,
            });
            return;
          }
        }
        this.scheduleReconnect();
        return;
      }

      if (!this.shouldReconnect) {
        this.setStatus('disconnected');
        return;
      }

      const base = API_ORIGIN
        ? API_ORIGIN.replace(/^http/, 'ws')
        : `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}`;
      const url = `${base}/api/v1/ws?ticket=${encodeURIComponent(ticket)}`;

      try {
        const ws = new WebSocket(url);
        this.socket = ws;

        ws.onopen = () => {
          if (this.socket !== ws) return;
          const isReconnect = this.hasConnectedOnce;
          this.hasConnectedOnce = true;
          this.retryAttempt = 0;
          this.lastActivityMs = Date.now();
          this.setStatus('connected');
          this.startHeartbeat();
          for (const listener of this.connectedListeners) {
            listener(isReconnect);
          }
        };

        ws.onmessage = (event: MessageEvent) => {
          if (this.socket !== ws) return;
          this.lastActivityMs = Date.now();
          if (typeof event.data !== 'string') return;
          let frame: WsFrame;
          try {
            frame = JSON.parse(event.data) as WsFrame;
          } catch {
            return;
          }
          if (!frame || typeof frame.type !== 'string') return;

          if (frame.type === 'pong') {
            return;
          }

          if (frame.type === 'system.force_disconnect') {
            const payload = frame.payload ?? {};
            const reason =
              typeof payload.reason === 'string' ? payload.reason : 'session_revoked';
            const detail =
              typeof payload.detail === 'string' ? payload.detail : '';
            this.triggerForceDisconnect({ reason, detail });
            return;
          }

          for (const listener of this.frameListeners) {
            listener(frame);
          }
        };

        ws.onerror = () => {
          // Close event will follow and handle backoff reconnect
        };

        ws.onclose = () => {
          if (this.socket !== ws) return;
          this.socket = null;
          this.stopHeartbeat();
          this.setStatus('disconnected');
          if (this.shouldReconnect) {
            this.scheduleReconnect();
          }
        };
      } catch {
        this.socket = null;
        this.setStatus('disconnected');
        this.scheduleReconnect();
      }
    })();

    try {
      await this.connectingPromise;
    } finally {
      this.connectingPromise = null;
    }
  }

  private triggerForceDisconnect(payload: ForceDisconnectPayload): void {
    this.disconnect();
    for (const listener of this.forceDisconnectListeners) {
      listener(payload);
    }
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    this.heartbeatTimer = setInterval(() => {
      if (!this.socket || this.socket.readyState !== WebSocket.OPEN) {
        return;
      }
      if (Date.now() - this.lastActivityMs > PONG_TIMEOUT_MS) {
        // Stale connection; force close so reconnect triggers cleanly
        this.socket.close(4000, 'heartbeat_timeout');
        return;
      }
      this.sendFrame('ping', {});
    }, HEARTBEAT_INTERVAL_MS);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer !== null) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private scheduleReconnect(): void {
    if (!this.shouldReconnect) return;
    this.clearReconnectTimer();

    const expDelay = Math.min(
      MAX_BACKOFF_MS,
      BASE_BACKOFF_MS * Math.pow(2, this.retryAttempt)
    );
    const jitter = Math.floor(Math.random() * Math.min(1000, expDelay * 0.3));
    const delay = expDelay + jitter;
    this.retryAttempt = Math.min(this.retryAttempt + 1, 10);

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.shouldReconnect) {
        void this.openConnection();
      }
    }, delay);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private setStatus(next: WsConnectionStatus): void {
    if (this.status === next) return;
    this.status = next;
    for (const listener of this.statusListeners) {
      listener(next);
    }
  }

  private bindOnlineListener(): void {
    if (this.onlineBound || typeof window === 'undefined') return;
    window.addEventListener('online', this.handleOnline);
    this.onlineBound = true;
  }

  private unbindOnlineListener(): void {
    if (!this.onlineBound || typeof window === 'undefined') return;
    window.removeEventListener('online', this.handleOnline);
    this.onlineBound = false;
  }
}

export const wsClient = new WsClient();
