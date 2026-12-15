import { create } from 'zustand';
import { apiClient, formatErrorMessage } from '../api/client';
import type { AdminGroupDTO, AuditLogDTO, UserDTO } from '../api/types';
import { toast } from './useToastStore';

interface AdminState {
  users: UserDTO[];
  usersTotal: number;
  usersPage: number;
  usersQuery: string;
  usersStatusFilter: '' | 'active' | 'banned';
  loadingUsers: boolean;

  groups: AdminGroupDTO[];
  groupsTotal: number;
  groupsPage: number;
  groupsQuery: string;
  groupsStatusFilter: '' | 'active' | 'banned' | 'disbanded';
  loadingGroups: boolean;

  auditLogs: AuditLogDTO[];
  auditTotal: number;
  auditPage: number;
  loadingAudit: boolean;

  fetchUsers: (opts?: {
    q?: string;
    status?: '' | 'active' | 'banned';
    page?: number;
  }) => Promise<void>;
  banUser: (userId: string, reason: string, durationMinutes?: number) => Promise<void>;
  unbanUser: (userId: string, reason?: string) => Promise<void>;

  fetchGroups: (opts?: {
    q?: string;
    status?: '' | 'active' | 'banned' | 'disbanded';
    page?: number;
  }) => Promise<void>;
  banGroup: (groupId: string, reason: string) => Promise<void>;
  unbanGroup: (groupId: string, reason?: string) => Promise<void>;

  fetchAuditLogs: (page?: number) => Promise<void>;
}

const PAGE_SIZE = 20;
const AUDIT_PAGE_SIZE = 50;

export const useAdminStore = create<AdminState>((set, get) => ({
  users: [],
  usersTotal: 0,
  usersPage: 1,
  usersQuery: '',
  usersStatusFilter: '',
  loadingUsers: false,

  groups: [],
  groupsTotal: 0,
  groupsPage: 1,
  groupsQuery: '',
  groupsStatusFilter: '',
  loadingGroups: false,

  auditLogs: [],
  auditTotal: 0,
  auditPage: 1,
  loadingAudit: false,

  fetchUsers: async (opts) => {
    const q = opts?.q !== undefined ? opts.q : get().usersQuery;
    const status = opts?.status !== undefined ? opts.status : get().usersStatusFilter;
    const page = opts?.page !== undefined ? opts.page : get().usersPage;

    set({
      loadingUsers: true,
      usersQuery: q,
      usersStatusFilter: status,
      usersPage: page,
    });
    try {
      const res = await apiClient.listAdminUsers({
        q: q.trim(),
        status,
        page,
        page_size: PAGE_SIZE,
      });
      set({
        users: res.users,
        usersTotal: res.total,
        loadingUsers: false,
      });
    } catch (err: unknown) {
      set({ loadingUsers: false });
      toast.error(formatErrorMessage(err, '获取用户列表失败'));
    }
  },

  banUser: async (userId, reason, durationMinutes) => {
    const { user } = await apiClient.banUser(userId, reason, durationMinutes);
    set((state) => ({
      users: state.users.map((u) => (u.id === user.id ? user : u)),
    }));
    toast.success(`已封禁用户 @${user.username}，其在线连接与会话已即时吊销`);
  },

  unbanUser: async (userId, reason = '') => {
    const { user } = await apiClient.unbanUser(userId, reason);
    set((state) => ({
      users: state.users.map((u) => (u.id === user.id ? user : u)),
    }));
    toast.success(`已解封用户 @${user.username}`);
  },

  fetchGroups: async (opts) => {
    const q = opts?.q !== undefined ? opts.q : get().groupsQuery;
    const status = opts?.status !== undefined ? opts.status : get().groupsStatusFilter;
    const page = opts?.page !== undefined ? opts.page : get().groupsPage;

    set({
      loadingGroups: true,
      groupsQuery: q,
      groupsStatusFilter: status,
      groupsPage: page,
    });
    try {
      const res = await apiClient.listAdminGroups({
        q: q.trim(),
        status,
        page,
        page_size: PAGE_SIZE,
      });
      set({
        groups: res.groups,
        groupsTotal: res.total,
        loadingGroups: false,
      });
    } catch (err: unknown) {
      set({ loadingGroups: false });
      toast.error(formatErrorMessage(err, '获取群组列表失败'));
    }
  },

  banGroup: async (groupId, reason) => {
    const { group } = await apiClient.banGroup(groupId, reason);
    set((state) => ({
      groups: state.groups.map((g) => (g.id === group.id ? group : g)),
    }));
    toast.success(`已封禁群组「${group.name}」，已广播通知在线群成员`);
  },

  unbanGroup: async (groupId, reason = '') => {
    const { group } = await apiClient.unbanGroup(groupId, reason);
    set((state) => ({
      groups: state.groups.map((g) => (g.id === group.id ? group : g)),
    }));
    toast.success(`已解封群组「${group.name}」`);
  },

  fetchAuditLogs: async (page) => {
    const targetPage = page !== undefined ? page : get().auditPage;
    set({ loadingAudit: true, auditPage: targetPage });
    try {
      const res = await apiClient.listAuditLogs({
        page: targetPage,
        page_size: AUDIT_PAGE_SIZE,
      });
      set({
        auditLogs: res.logs,
        auditTotal: res.total,
        loadingAudit: false,
      });
    } catch (err: unknown) {
      set({ loadingAudit: false });
      toast.error(formatErrorMessage(err, '加载审计日志失败'));
    }
  },
}));
