import { useEffect, useMemo, useState } from 'react';
import { Capacitor } from '@capacitor/core';
import {
  Download,
  MessageSquare,
  ShieldAlert,
  ShieldCheck,
  Users,
  Volume2,
  VolumeX,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import { apiClient, type AppVersionDTO } from './api/client';
import { notifications } from './utils/notifications';
import { sound } from './utils/sound';
import { APP_BUILD } from './version';
import { Avatar } from './components/Avatar';
import { SecurityModal } from './components/SecurityModal';
import { ToastContainer } from './components/Toast';
import { AdminPanel } from './features/admin/AdminPanel';
import { AuthPage } from './features/auth/AuthPage';
import { KeyRecoveryView } from './features/auth/KeyRecoveryView';
import { KeySetupModal } from './features/auth/KeySetupModal';
import { ChatPanel } from './features/chat/ChatPanel';
import { ConversationList } from './features/chat/ConversationList';
import { ContactsPanel } from './features/contacts/ContactsPanel';
import { CreateGroupModal } from './features/groups/CreateGroupModal';
import { GroupDrawer } from './features/groups/GroupDrawer';
import { JoinGroupModal } from './features/groups/JoinGroupModal';
import { useAuthStore } from './stores/useAuthStore';
import { useChatStore } from './stores/useChatStore';
import { wsClient } from './ws/client';

type NavSection = 'chats' | 'contacts' | 'admin';

export function App() {
  const user = useAuthStore((s) => s.user);
  const keyStatus = useAuthStore((s) => s.keyStatus);
  const authLoading = useAuthStore((s) => s.authLoading);
  const checkSession = useAuthStore((s) => s.checkSession);
  const handleForceDisconnect = useAuthStore((s) => s.handleForceDisconnect);

  const wsStatus = useChatStore((s) => s.wsStatus);
  const conversations = useChatStore((s) => s.conversations);
  const incomingRequests = useChatStore((s) => s.incomingRequests);
  const activeConversationId = useChatStore((s) => s.activeConversationId);
  const setWsStatus = useChatStore((s) => s.setWsStatus);
  const bootstrapChat = useChatStore((s) => s.bootstrapChat);
  const selectConversation = useChatStore((s) => s.selectConversation);
  const handleWsFrame = useChatStore((s) => s.handleWsFrame);
  const syncAfterReconnect = useChatStore((s) => s.syncAfterReconnect);
  const resetStore = useChatStore((s) => s.resetStore);

  const [section, setSection] = useState<NavSection>('chats');
  const [mobileShowChat, setMobileShowChat] = useState(false);
  const [showCreateGroup, setShowCreateGroup] = useState(false);
  const [showJoinGroup, setShowJoinGroup] = useState(false);
  const [drawerGroupId, setDrawerGroupId] = useState<string | null>(null);
  const [showSecurityModal, setShowSecurityModal] = useState(false);
  const [soundEnabled, setSoundEnabled] = useState(() => sound.isEnabled());
  const [availableUpdate, setAvailableUpdate] = useState<AppVersionDTO | null>(null);

  const handleToggleSound = () => {
    const next = !soundEnabled;
    sound.setEnabled(next);
    setSoundEnabled(next);
  };

  useEffect(() => {
    const isNative = Capacitor.isNativePlatform();
    document.documentElement.classList.toggle('is-native-android', isNative);
    void checkSession();
    if (isNative) {
      void apiClient
        .getAppVersion()
        .then((info) => {
          if (info && info.build > APP_BUILD && info.apk_url) {
            setAvailableUpdate(info);
          }
        })
        .catch(() => {
          // Ignore silent background update check failure
        });
    }
  }, [checkSession]);

  const isUnlocked = Boolean(user && keyStatus === 'unlocked');

  useEffect(() => {
    if (!isUnlocked) return;
    void notifications.requestPermission();
    let cleanup: (() => void) | undefined;
    void notifications
      .registerClickHandler((convId) => {
        setSection('chats');
        setMobileShowChat(true);
        void selectConversation(convId);
      })
      .then((fn) => {
        cleanup = fn;
      });
    return () => {
      cleanup?.();
    };
  }, [isUnlocked, selectConversation]);

  useEffect(() => {
    if (!isUnlocked) {
      wsClient.disconnect();
      resetStore();
      setDrawerGroupId(null);
      setShowSecurityModal(false);
      return;
    }

    const unsubStatus = wsClient.onStatusChange((status) => {
      setWsStatus(status);
    });
    const unsubFrame = wsClient.onFrame((frame) => {
      void handleWsFrame(frame);
    });
    const unsubConnected = wsClient.onConnected((isReconnect) => {
      if (isReconnect) {
        void syncAfterReconnect();
      }
    });
    const unsubForce = wsClient.onForceDisconnect(({ reason, detail }) => {
      resetStore();
      handleForceDisconnect(reason, detail);
    });

    void bootstrapChat().then(() => {
      wsClient.connect();
    });

    return () => {
      unsubStatus();
      unsubFrame();
      unsubConnected();
      unsubForce();
      wsClient.disconnect();
    };
  }, [
    isUnlocked,
    user?.id,
    bootstrapChat,
    handleForceDisconnect,
    handleWsFrame,
    resetStore,
    setWsStatus,
    syncAfterReconnect,
  ]);

  const totalUnread = useMemo(
    () => conversations.reduce((sum, c) => sum + Math.max(0, c.unread_count), 0),
    [conversations]
  );

  const pendingFriendCount = useMemo(
    () => incomingRequests.filter((r) => r.status === 'pending').length,
    [incomingRequests]
  );

  if (authLoading) {
    return (
      <div className="splash-screen">
        <div className="splash-card">
          <div className="brand-mark brand-mark-emerald">
            <ShieldCheck size={30} />
          </div>
          <div className="splash-title">CipherRoom</div>
          <div className="splash-sub">加载中...</div>
        </div>
        <ToastContainer />
      </div>
    );
  }

  if (!user) {
    return (
      <>
        <AuthPage />
        <ToastContainer />
      </>
    );
  }

  if (keyStatus === 'uninitialized') {
    return (
      <>
        <KeySetupModal />
        <ToastContainer />
      </>
    );
  }

  if (keyStatus === 'locked_needs_recovery') {
    return (
      <>
        <KeyRecoveryView />
        <ToastContainer />
      </>
    );
  }

  const isSuperAdmin = user.system_role === 'super_admin';

  const handleOpenChatFromContacts = (conversationId: string) => {
    setSection('chats');
    setMobileShowChat(true);
    void selectConversation(conversationId);
  };

  const wsLabel =
    wsStatus === 'connected'
      ? '已连接'
      : wsStatus === 'connecting'
        ? '连接中...'
        : '已断开';

  return (
    <div className="app-shell">
      {/* Left Navigation Rail */}
      <nav className="nav-rail" aria-label="主导航">
        <div className="nav-rail-top">
          <div className="rail-brand" title="CipherRoom · 端到端加密聊天室">
            <ShieldCheck size={22} />
          </div>

          <button
            type="button"
            className={`rail-btn${section === 'chats' ? ' active' : ''}`}
            onClick={() => setSection('chats')}
            title="加密会话"
            aria-label="加密会话"
          >
            <MessageSquare size={20} />
            {totalUnread > 0 && (
              <span className="rail-badge">
                {totalUnread > 99 ? '99+' : totalUnread}
              </span>
            )}
          </button>

          <button
            type="button"
            className={`rail-btn${section === 'contacts' ? ' active' : ''}`}
            onClick={() => setSection('contacts')}
            title="通讯录与好友"
            aria-label="通讯录与好友"
          >
            <Users size={20} />
            {pendingFriendCount > 0 && (
              <span className="rail-badge">{pendingFriendCount}</span>
            )}
          </button>

          {isSuperAdmin && (
            <button
              type="button"
              className={`rail-btn rail-btn-admin${
                section === 'admin' ? ' active' : ''
              }`}
              onClick={() => setSection('admin')}
              title="超级管理员治理控制台"
              aria-label="超级管理员治理控制台"
            >
              <ShieldAlert size={20} />
            </button>
          )}
        </div>

        <div className="nav-rail-bottom">
          <div
            className={`ws-indicator ws-${wsStatus}`}
            title={wsLabel}
            aria-label={wsLabel}
          >
            {wsStatus === 'disconnected' ? <WifiOff size={15} /> : <Wifi size={15} />}
          </div>

          <button
            type="button"
            className={`rail-btn${soundEnabled ? '' : ' muted-sound'}`}
            onClick={handleToggleSound}
            title={soundEnabled ? '音效已开启（点击静音）' : '音效已静音（点击开启）'}
            aria-label={soundEnabled ? '关闭音效' : '开启音效'}
          >
            {soundEnabled ? <Volume2 size={18} /> : <VolumeX size={18} />}
          </button>

          <button
            type="button"
            className="rail-btn"
            onClick={() => setShowSecurityModal(true)}
            title="加密密钥与安全设置"
            aria-label="安全设置"
          >
            <ShieldCheck size={19} />
          </button>

          <button
            type="button"
            className="rail-avatar-btn"
            onClick={() => setShowSecurityModal(true)}
            title={`${user.display_name || user.username} (@${user.username}) · 点击管理安全与登出`}
          >
            <Avatar
              name={user.display_name || user.username}
              seed={user.id}
              size="sm"
            />
          </button>
        </div>
      </nav>

      {/* Main Content Area */}
      {section === 'chats' && (
        <div
          className={`workspace-chat${
            mobileShowChat && activeConversationId ? ' mobile-chat-open' : ''
          }`}
        >
          <aside className="workspace-sidebar">
            <ConversationList
              onOpenCreateGroup={() => setShowCreateGroup(true)}
              onOpenJoinGroup={() => setShowJoinGroup(true)}
              onOpenAddFriend={() => setSection('contacts')}
              onSelectDone={() => setMobileShowChat(true)}
            />
          </aside>

          <main className="workspace-main">
            <ChatPanel
              onOpenGroupDrawer={(gid) => setDrawerGroupId(gid)}
              onMobileBack={() => setMobileShowChat(false)}
            />
          </main>
        </div>
      )}

      {section === 'contacts' && (
        <main className="workspace-full">
          <ContactsPanel
            onOpenChat={handleOpenChatFromContacts}
          />
        </main>
      )}

      {section === 'admin' && isSuperAdmin && (
        <main className="workspace-full">
          <AdminPanel />
        </main>
      )}

      {/* Modals & Drawers */}
      {showCreateGroup && (
        <CreateGroupModal
          onClose={() => setShowCreateGroup(false)}
          onCreated={() => {
            setSection('chats');
            setMobileShowChat(true);
          }}
        />
      )}

      {showJoinGroup && (
        <JoinGroupModal
          onClose={() => setShowJoinGroup(false)}
          onJoined={() => {
            setSection('chats');
            setMobileShowChat(true);
          }}
        />
      )}

      {drawerGroupId && (
        <GroupDrawer
          groupId={drawerGroupId}
          onClose={() => setDrawerGroupId(null)}
        />
      )}

      {showSecurityModal && (
        <SecurityModal onClose={() => setShowSecurityModal(false)} />
      )}

      {availableUpdate && (
        <div className="update-banner" role="status">
          <div className="update-banner-info">
            <div className="update-banner-title">
              发现新版本 v{availableUpdate.version}
            </div>
            {availableUpdate.notes && (
              <div className="update-banner-notes">{availableUpdate.notes}</div>
            )}
          </div>
          <a
            href={availableUpdate.apk_url}
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-primary btn-xs"
          >
            <Download size={13} />
            <span>立即更新</span>
          </a>
          <button
            type="button"
            className="icon-btn icon-btn-sm"
            onClick={() => setAvailableUpdate(null)}
            aria-label="忽略更新提示"
          >
            <X size={15} />
          </button>
        </div>
      )}

      <ToastContainer />
    </div>
  );
}

export default App;
