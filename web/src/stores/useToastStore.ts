import { create } from 'zustand';

export type ToastLevel = 'info' | 'success' | 'warning' | 'error';

export interface ToastItem {
  id: string;
  level: ToastLevel;
  title?: string;
  message: string;
  durationMs: number;
}

interface ToastState {
  toasts: ToastItem[];
  push: (input: {
    level: ToastLevel;
    message: string;
    title?: string;
    durationMs?: number;
  }) => string;
  dismiss: (id: string) => void;
  clearAll: () => void;
}

let toastCounter = 0;

export const useToastStore = create<ToastState>((set, get) => ({
  toasts: [],
  push: ({ level, message, title, durationMs = 4200 }) => {
    const id = `toast_${Date.now()}_${++toastCounter}`;
    const item: ToastItem = { id, level, title, message, durationMs };
    set((state) => ({
      toasts: [...state.toasts.slice(-4), item],
    }));
    if (durationMs > 0) {
      setTimeout(() => {
        get().dismiss(id);
      }, durationMs);
    }
    return id;
  },
  dismiss: (id) => {
    set((state) => ({
      toasts: state.toasts.filter((t) => t.id !== id),
    }));
  },
  clearAll: () => set({ toasts: [] }),
}));

export const toast = {
  info(message: string, title?: string): void {
    useToastStore.getState().push({ level: 'info', message, title });
  },
  success(message: string, title?: string): void {
    useToastStore.getState().push({ level: 'success', message, title });
  },
  warning(message: string, title?: string): void {
    useToastStore.getState().push({ level: 'warning', message, title, durationMs: 5500 });
  },
  error(message: string, title?: string): void {
    useToastStore.getState().push({ level: 'error', message, title, durationMs: 6000 });
  },
};
