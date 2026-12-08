import React, { useEffect, useState } from 'react';
import {
  Shield,
  LayoutDashboard,
  Sliders,
  Laptop,
  AlertTriangle,
  Database,
  FlaskConical,
  FileBarChart2,
  LogOut,
  Bell,
} from 'lucide-react';
import { apiRequest, connectConsoleWS, getStoredToken, setStoredToken } from './api/client';
import type { User } from './types';
import { LoginPage } from './pages/LoginPage';
import { DashboardPage } from './pages/DashboardPage';
import { PoliciesPage } from './pages/PoliciesPage';
import { AgentsPage } from './pages/AgentsPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { RulesPage } from './pages/RulesPage';
import { SandboxPage } from './pages/SandboxPage';
import { ReportsPage } from './pages/ReportsPage';

const NAV_ITEMS = [
  { id: 'dashboard', label: '安全态势大屏', icon: LayoutDashboard, section: '监控运营' },
  { id: 'policies', label: '策略编排与下发', icon: Sliders, section: '核心管控' },
  { id: 'agents', label: '终端资产与同步', icon: Laptop, section: '核心管控' },
  { id: 'incidents', label: '拦截事件与取证', icon: AlertTriangle, section: '核心管控' },
  { id: 'rules', label: '敏感规则与正则助手', icon: Database, section: '识别底座' },
  { id: 'sandbox', label: 'POC 演练与在线检测', icon: FlaskConical, section: '演示交付' },
  { id: 'reports', label: '合规与 POC 报告', icon: FileBarChart2, section: '演示交付' },
];

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [activeTab, setActiveTab] = useState('dashboard');
  const [toast, setToast] = useState<string | null>(null);
  const [refreshSignal, setRefreshSignal] = useState(0);
  const [wsAlive, setWsAlive] = useState(false);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => {
      setToast((cur) => (cur === msg ? null : cur));
    }, 4500);
  };

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setAuthChecked(true);
      return;
    }
    apiRequest<User>('/api/v1/auth/me')
      .then((u) => setUser(u))
      .catch(() => setStoredToken(null))
      .finally(() => setAuthChecked(true));
  }, []);

  useEffect(() => {
    if (!user) return;
    let ws: WebSocket | null = null;
    try {
      ws = connectConsoleWS((msg) => {
        if (msg.type === 'NEW_INCIDENT') {
          const inc = msg.incident as { agent_hostname?: string; policy_name?: string; action_taken?: string };
          showToast(`实时拦截告警：${inc.agent_hostname || '终端'} 触发「${inc.policy_name}」(${inc.action_taken})`);
          setRefreshSignal((n) => n + 1);
        } else if (msg.type === 'AGENT_SYNCED') {
          showToast(`终端 ${msg.hostname} 已完成策略包 v${msg.version} 验签热更新`);
          setRefreshSignal((n) => n + 1);
        } else if (msg.type === 'AGENT_REGISTERED' || msg.type === 'AGENT_STATUS') {
          setRefreshSignal((n) => n + 1);
        }
      });
      ws.onopen = () => setWsAlive(true);
      ws.onclose = () => setWsAlive(false);
    } catch {
      setWsAlive(false);
    }
    return () => {
      ws?.close();
    };
  }, [user]);

  const handleLogout = () => {
    setStoredToken(null);
    setUser(null);
  };

  if (!authChecked) {
    return <div style={{ padding: 48, textAlign: 'center', color: '#64748b' }}>正在初始化安全控制台...</div>;
  }

  if (!user) {
    return <LoginPage onSuccess={(u) => setUser(u)} />;
  }

  const currentNav = NAV_ITEMS.find((i) => i.id === activeTab);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-mark">
            <Shield size={19} />
          </div>
          <div>
            <div className="brand-title">终端数据防泄密</div>
            <div className="brand-sub">Endpoint DLP Console</div>
          </div>
        </div>

        <nav className="sidebar-nav">
          {['监控运营', '核心管控', '识别底座', '演示交付'].map((sec) => (
            <React.Fragment key={sec}>
              <div className="nav-section-label">{sec}</div>
              {NAV_ITEMS.filter((item) => item.section === sec).map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    id={`nav-${item.id}`}
                    className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
                    onClick={() => setActiveTab(item.id)}
                  >
                    <Icon size={16} />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </React.Fragment>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div>
            <div style={{ color: '#fff', fontSize: 13, fontWeight: 600 }}>{user.display_name || user.username}</div>
            <div style={{ fontSize: 11, color: '#94a3b8' }}>角色：{user.role}</div>
          </div>
          <button className="btn btn-ghost btn-sm" style={{ color: '#cbd5e1' }} onClick={handleLogout} title="退出登录">
            <LogOut size={15} />
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <h1 className="topbar-title">{currentNav?.label || '安全控制台'}</h1>
          <div className="topbar-meta">
            <span className="live-indicator">
              <span className="live-dot" />
              {wsAlive ? '实时推送通道已连接' : '控制面运行中'}
            </span>
          </div>
        </header>

        <main className="page-content">
          {activeTab === 'dashboard' && (
            <DashboardPage refreshSignal={refreshSignal} onNavigate={(t) => setActiveTab(t)} />
          )}
          {activeTab === 'policies' && <PoliciesPage onToast={showToast} />}
          {activeTab === 'agents' && <AgentsPage refreshSignal={refreshSignal} onToast={showToast} />}
          {activeTab === 'incidents' && <IncidentsPage refreshSignal={refreshSignal} onToast={showToast} />}
          {activeTab === 'rules' && <RulesPage onToast={showToast} />}
          {activeTab === 'sandbox' && <SandboxPage onToast={showToast} />}
          {activeTab === 'reports' && <ReportsPage onToast={showToast} />}
        </main>
      </div>

      {toast && (
        <div className="toast">
          <Bell size={16} color="#38bdf8" />
          <span>{toast}</span>
        </div>
      )}
    </div>
  );
}
