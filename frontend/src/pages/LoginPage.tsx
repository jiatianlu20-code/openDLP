import React, { useState } from 'react';
import { ShieldCheck, Lock, User as UserIcon } from 'lucide-react';
import { apiRequest, setStoredToken } from '../api/client';
import type { User } from '../types';

interface Props {
  onSuccess: (user: User) => void;
}

export const LoginPage: React.FC<Props> = ({ onSuccess }) => {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('Admin@123456');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const data = await apiRequest<{ access_token: string; user: User }>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      setStoredToken(data.access_token);
      onSuccess(data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : '登录失败');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-shell">
      <div className="login-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 24 }}>
          <div className="brand-mark" style={{ width: 42, height: 42 }}>
            <ShieldCheck size={24} />
          </div>
          <div>
            <h1 style={{ margin: 0, fontSize: 19, fontWeight: 700, color: '#0f172a' }}>
              企业终端数据防泄密平台
            </h1>
            <div style={{ fontSize: 12.5, color: '#64748b' }}>
              Endpoint DLP · 统一策略下发与合规审计控制台
            </div>
          </div>
        </div>

        {error && (
          <div className="banner banner-danger" style={{ marginBottom: 16 }}>
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label className="form-label" htmlFor="login-username">管理员账号</label>
            <div style={{ position: 'relative' }}>
              <UserIcon size={15} style={{ position: 'absolute', left: 11, top: 11, color: '#94a3b8' }} />
              <input
                id="login-username"
                className="input"
                style={{ paddingLeft: 34 }}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>
          </div>

          <div className="form-group">
            <label className="form-label" htmlFor="login-password">密码</label>
            <div style={{ position: 'relative' }}>
              <Lock size={15} style={{ position: 'absolute', left: 11, top: 11, color: '#94a3b8' }} />
              <input
                id="login-password"
                type="password"
                className="input"
                style={{ paddingLeft: 34 }}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>
          </div>

          <button
            id="login-submit"
            type="submit"
            className="btn btn-primary"
            style={{ width: '100%', padding: '10px 16px', marginTop: 6 }}
            disabled={loading}
          >
            {loading ? '正在验证身份...' : '登录安全管理控制台'}
          </button>
        </form>

        <div
          style={{
            marginTop: 22,
            paddingTop: 16,
            borderTop: '1px solid #e2e8f0',
            fontSize: 12,
            color: '#64748b',
          }}
        >
          <div style={{ fontWeight: 600, color: '#475569', marginBottom: 4 }}>POC 预置体验账号</div>
          <div>超级管理员：<span className="mono">admin / Admin@123456</span></div>
          <div>合规审计员：<span className="mono">auditor / Audit@123456</span></div>
        </div>
      </div>
    </div>
  );
};
