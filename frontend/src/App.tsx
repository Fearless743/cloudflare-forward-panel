import { lazy } from 'react'
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { ConfigProvider } from 'antd'
import zhCN from 'antd/locale/zh_CN'
import Layout from './components/Layout'
import Login from './pages/Login'
import ChangePassword from './pages/ChangePassword'

// 业务页面按需加载，减小首屏体积
const Zones = lazy(() => import('./pages/Zones'))
const DnsRecords = lazy(() => import('./pages/DnsRecords'))
const ForwardRules = lazy(() => import('./pages/ForwardRules'))
const SslSettings = lazy(() => import('./pages/SslSettings'))
const Accounts = lazy(() => import('./pages/Accounts'))
const Users = lazy(() => import('./pages/Users'))
const Settings = lazy(() => import('./pages/Settings'))

// 设计 token：90% 中性色 + 10% 单一强调色，间距遵循 4px 网格
const appTheme = {
  token: {
    colorPrimary: '#f6821f',
    colorText: '#181818',
    colorTextSecondary: '#6a6a6a',
    colorTextTertiary: '#8c8c8c',
    colorBgContainer: '#ffffff',
    colorBgLayout: '#ffffff',
    colorBorder: '#ececec',
    colorBorderSecondary: '#ececec',
    fontFamily: "'Geist', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
    fontSize: 14,
    borderRadius: 8,
    borderRadiusSM: 8,
    borderRadiusLG: 12,
    borderRadiusXS: 4,
    controlHeight: 40,
    controlHeightSM: 32,
    controlHeightLG: 48,
    boxShadow: 'none',
  },
  components: {
    Button: {
      defaultShadow: 'none',
      primaryShadow: 'none',
      dangerShadow: 'none',
    },
    Table: {
      headerBg: '#fafafa',
      headerColor: '#6a6a6a',
      headerSplitColor: 'transparent',
      borderColor: '#ececec',
      rowHoverBg: '#fafafa',
      cellPaddingBlock: 12,
      cellPaddingInline: 16,
    },
    Card: {
      headerFontSize: 18,
      headerFontWeight: 600,
    },
    Menu: {
      itemBorderRadius: 8,
    },
    Input: {
      activeShadow: 'none',
    },
    Select: {
      optionSelectedBg: 'rgba(246, 130, 31, 0.08)',
    },
  },
}

// 路由守卫
function PrivateRoute({ children }: { children: React.ReactNode }) {
  const token = localStorage.getItem('token')
  if (!token) {
    return <Navigate to="/login" replace />
  }
  return <>{children}</>
}

function App() {
  return (
    <ConfigProvider locale={zhCN} theme={appTheme}>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/change-password" element={<ChangePassword />} />
          <Route
            path="/"
            element={
              <PrivateRoute>
                <Layout />
              </PrivateRoute>
            }
          >
            <Route index element={<Navigate to="/forward-rules" replace />} />
            <Route path="forward-rules" element={<ForwardRules />} />
            <Route path="zones" element={<Zones />} />
            <Route path="zones/:zoneId/dns" element={<DnsRecords />} />
            <Route path="zones/:zoneId/ssl" element={<SslSettings />} />
            <Route path="accounts" element={<Accounts />} />
            <Route path="users" element={<Users />} />
            <Route path="settings" element={<Settings />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </ConfigProvider>
  )
}

export default App
