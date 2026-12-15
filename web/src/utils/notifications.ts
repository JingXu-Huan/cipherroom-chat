import { Capacitor } from '@capacitor/core';
import { LocalNotifications } from '@capacitor/local-notifications';

let permissionRequested = false;
let nextNotificationId = 1000;

export type NotificationPermissionState = 'granted' | 'denied' | 'prompt' | 'unsupported';

async function ensureNativeChannel(): Promise<void> {
  if (!Capacitor.isNativePlatform()) return;
  try {
    await LocalNotifications.createChannel({
      id: 'cipherroom_messages_v2',
      name: '聊天消息通知',
      description: '接收新消息与好友申请提醒（横幅+振动）',
      importance: 5,
      visibility: 1,
      vibration: true,
    });
  } catch {
    // Ignore channel creation errors on older Android versions
  }
}

export const notifications = {
  async getPermissionStatus(): Promise<NotificationPermissionState> {
    if (Capacitor.isNativePlatform()) {
      try {
        const status = await LocalNotifications.checkPermissions();
        if (status.display === 'granted') return 'granted';
        if (status.display === 'denied') return 'denied';
        return 'prompt';
      } catch {
        return 'unsupported';
      }
    }
    if (typeof window !== 'undefined' && 'Notification' in window) {
      if (Notification.permission === 'granted') return 'granted';
      if (Notification.permission === 'denied') return 'denied';
      return 'prompt';
    }
    return 'unsupported';
  },

  async requestPermission(force = false): Promise<NotificationPermissionState> {
    if (permissionRequested && !force) {
      return this.getPermissionStatus();
    }
    permissionRequested = true;

    if (Capacitor.isNativePlatform()) {
      try {
        const status = await LocalNotifications.checkPermissions();
        if (status.display !== 'granted') {
          await LocalNotifications.requestPermissions();
        }
        await ensureNativeChannel();
      } catch {
        // Ignore permission errors
      }
      return this.getPermissionStatus();
    }

    if (typeof window !== 'undefined' && 'Notification' in window) {
      try {
        if (Notification.permission === 'default') {
          await Notification.requestPermission();
        }
      } catch {
        // Ignore browser permission errors
      }
      return this.getPermissionStatus();
    }
    return 'unsupported';
  },

  async registerClickHandler(
    onOpenConversation: (conversationId: string) => void
  ): Promise<() => void> {
    if (!Capacitor.isNativePlatform()) {
      return () => {};
    }
    try {
      const handle = await LocalNotifications.addListener(
        'localNotificationActionPerformed',
        (event) => {
          const tag = event.notification?.extra?.tag;
          if (typeof tag === 'string' && tag && tag !== 'friend_request' && tag !== 'friend_accepted' && tag !== 'test') {
            onOpenConversation(tag);
          }
        }
      );
      return () => {
        void handle.remove();
      };
    } catch {
      return () => {};
    }
  },

  async notify(title: string, body: string, tag?: string, forceShow = false): Promise<void> {
    const cleanTitle = title.trim() || 'CipherRoom';
    const cleanBody = body.trim() || '收到一条新消息';

    if (Capacitor.isNativePlatform()) {
      try {
        const perm = await LocalNotifications.checkPermissions();
        if (perm.display !== 'granted') return;
        await ensureNativeChannel();
        const id = nextNotificationId++;
        if (nextNotificationId > 2_000_000_000) {
          nextNotificationId = 1000;
        }
        await LocalNotifications.schedule({
          notifications: [
            {
              id,
              title: cleanTitle,
              body: cleanBody,
              channelId: 'cipherroom_messages_v2',
              extra: tag ? { tag } : undefined,
            },
          ],
        });
        if (typeof navigator !== 'undefined' && typeof navigator.vibrate === 'function') {
          navigator.vibrate([120, 60, 120]);
        }
      } catch {
        // Ignore scheduling errors
      }
      return;
    }

    if (
      typeof window !== 'undefined' &&
      'Notification' in window &&
      Notification.permission === 'granted' &&
      (forceShow || (typeof document !== 'undefined' && document.hidden))
    ) {
      try {
        const n = new Notification(cleanTitle, { body: cleanBody, tag });
        n.onclick = () => {
          window.focus();
          n.close();
        };
      } catch {
        // Ignore Web Notification errors
      }
    }
  },
};
