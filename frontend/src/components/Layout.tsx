import { Suspense, useState, useEffect } from 'react'
import { Outlet, useNavigate, useLocation } from 'react-router-dom'
import { Layout as AntLayout, Menu, Dropdown, Avatar, Space, Typography } from 'antd'
import {
  GlobalOutlined,
  ClusterOutlined,
  SafetyCertificateOutlined,
  SwapOutlined,
  UserOutlined,
  TeamOutlined,
  LogoutOutlined,
  SettingOutlined,
} from '@ant-design/icons'

const { Header, Sider, Content } = AntLayout
const { Text } = Typography

function Layout() {
  const [collapsed, setCollapsed] = useState(false)
  const [user, setUser] = useState<{ username: string; role: string } | null>(null)
  const navigate = useNavigate()
  const location = useLocation()

  useEffect(() => {
    const userStr = localStorage.getItem('user')
    if (userStr) {
      setUser(JSON.parse(userStr))
    }
  }, [])

  const handleLogout = () => {
    localStorage.removeItem('token')
    localStorage.removeItem('user')
    navigate('/login')
  }

  const menuItems = [
    {
      key: '/forward-rules',
      icon: <SwapOutlined />,
      label: '端口转发',
    },
  ]

  if (user?.role === 'admin') {
    menuItems.push({
      key: '/zones',
      icon: <GlobalOutlined />,
      label: '域名管理',
    })
    menuItems.push({
      key: '/accounts',
      icon: <UserOutlined />,
      label: '账号管理',
    })
    menuItems.push({
      key: '/users',
      icon: <TeamOutlined />,
      label: '用户管理',
    })
    menuItems.push({
      key: '/settings',
      icon: <SettingOutlined />,
      label: '系统设置',
    })
  }

  const zoneMatch = location.pathname.match(/\/zones\/([^/]+)/)
  const currentZoneId = zoneMatch?.[1]

  const getSelectedKey = () => {
    if (location.pathname.includes('/dns')) return 'dns'
    if (location.pathname.includes('/origin-rules')) return 'origin-rules'
    if (location.pathname.includes('/ssl')) return 'ssl'
    return location.pathname
  }

  const userMenuItems = [
    {
      key: 'logout',
      icon: <LogoutOutlined />,
      label: '退出登录',
      onClick: handleLogout,
    },
  ]

  return (
    <AntLayout style={{ minHeight: '100vh', background: '#fff' }}>
      <Sider
        collapsible
        collapsed={collapsed}
        onCollapse={setCollapsed}
        width={224}
        collapsedWidth={80}
        style={{ background: '#fff', borderRight: '1px solid #ececec' }}
      >
        <div style={{ height: 72, display: 'flex', alignItems: 'center', padding: '0 24px' }}>
          <Text strong style={{ fontSize: 18, color: '#181818', whiteSpace: 'nowrap' }}>
            {collapsed ? 'CF' : 'CF Panel'}
          </Text>
        </div>
        <Menu
          mode="inline"
          selectedKeys={[getSelectedKey()]}
          onClick={({ key }) => navigate(key)}
          items={menuItems}
          style={{ background: '#fff', borderInlineEnd: 'none' }}
        />

        {currentZoneId && (
          <Menu
            mode="inline"
            selectedKeys={[getSelectedKey()]}
            onClick={({ key }) => navigate(`/zones/${currentZoneId}/${key}`)}
            items={[
              { key: 'dns', icon: <ClusterOutlined />, label: 'DNS 记录' },
              { key: 'ssl', icon: <SafetyCertificateOutlined />, label: 'SSL/TLS' },
            ]}
            style={{ background: '#fff', borderInlineEnd: 'none' }}
          />
        )}
      </Sider>
      <AntLayout>
        <Header
          style={{
            height: 72,
            padding: '0 40px',
            background: '#fff',
            borderBottom: '1px solid #ececec',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'flex-end',
          }}
        >
          <Dropdown menu={{ items: userMenuItems }} placement="bottomRight">
            <Space style={{ cursor: 'pointer' }}>
              <Avatar size={32} icon={<UserOutlined />} style={{ background: '#f0f0f0', color: '#6a6a6a' }} />
              <Text>{user?.username || '用户'}</Text>
            </Space>
          </Dropdown>
        </Header>
        <Content style={{ minHeight: 360 }}>
          <div className="page">
            <Suspense fallback={<div className="soft-text" style={{ padding: 32 }}>加载中…</div>}>
              <Outlet />
            </Suspense>
          </div>
        </Content>
      </AntLayout>
    </AntLayout>
  )
}

export default Layout
