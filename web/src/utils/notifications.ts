import { Capacitor } from '@capacitor/core';
import { LocalNotifications } from '@capacitor/local-notifications';

let permissionRequested = false;
let nextNotificationId = 1000;

async function ensureNativeChannel(): Promise<void> {
  if (!Capacitor.isNativePlatform()) return;
  try {
    await LocalNotifications.createChannel({
      id: 'cipherroom_messages',
      name: '聊天消息通知',
      description: '接收新消息与好友申请提醒',
      importance: 4,
      visibility: 1,
    });
  } catch {
    // Ignore channel creation errors on older Android versions
  }
}

export const notifications = {
  async requestPermission(): Promise<void> {
    if (permissionRequested) return;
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
      return;
    }

    if (typeof window !== 'undefined' && 'Notification' in window) {
      try {
        if (Notification.permission === 'default') {
          await Notification.requestPermission();
        }
      } catch {
        // Ignore browser permission errors
      }
    }
  },

  async notify(title: string, body: string, tag?: string): Promise<void> {
    const cleanTitle = title.trim() || 'CipherRoom';
    const cleanBody = body.trim() || '收到一条新消息';

    if (Capacitor.isNativePlatform()) {
      try {
        const perm = await LocalNotifications.checkPermissions();
        if (perm.display !== 'granted') return;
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
              channelId: 'cipherroom_messages',
              extra: tag ? { tag } : undefined,
            },
          ],
        });
      } catch {
        // Ignore scheduling errors
      }
      return;
    }

    if (
      typeof window !== 'undefined' &&
      'Notification' in window &&
      Notification.permission === 'granted' &&
      typeof document !== 'undefined' &&
      document.hidden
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
