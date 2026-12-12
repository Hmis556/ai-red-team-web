# ARL 资产灯塔系统 - 完整 API 端点列表

> **说明**: ARL（资产灯塔）是第三方开源资产侦察系统，本文件仅整理其 HTTP API 端点，供自动化对接参考。
> **目标**: `https://<ARL_HOST>:<ARL_PORT>`  
> **基础路径**: `/api` (所有 API 前需加此前缀)  
> **示例**: `POST https://<ARL_HOST>:<ARL_PORT>/api/user/login`  
> **提取来源**: 前端 JS 文件 (app~*.js 及异步 chunk)  
> **总计**: **83 个 API 端点**

---

## 1. 用户认证 (3)
| 端点 | 说明 |
|------|------|
| `POST /api/user/login` | 用户登录 |
| `POST /api/user/logout` | 用户登出 |
| `POST /api/user/change_pass` | 修改密码 |

## 2. 策略管理 (5)
| 端点 | 说明 |
|------|------|
| `GET /api/policy/` | 策略列表 |
| `POST /api/policy/add/` | 添加策略 |
| `POST /api/policy/delete/` | 删除策略 |
| `POST /api/policy/edit/` | 编辑策略 |
| `/api/task/policy/` | 任务策略关联 |

## 3. 任务管理 (7)
| 端点 | 说明 |
|------|------|
| `GET /api/task/` | 任务列表 |
| `POST /api/task/batch_stop/` | 批量停止任务 |
| `POST /api/task/delete/` | 删除任务 |
| `POST /api/task/restart/` | 重启任务 |
| `POST /api/task/stop/` | 停止任务 |
| `/api/task/sync/` | 同步任务 |
| `/api/task/sync_scope/` | 同步任务范围 |

## 4. 任务调度 (4)
| 端点 | 说明 |
|------|------|
| `GET /api/task_schedule/` | 任务调度列表 |
| `POST /api/task_schedule/delete/` | 删除任务调度 |
| `POST /api/task_schedule/recover/` | 恢复任务调度 |
| `POST /api/task_schedule/stop/` | 停止任务调度 |

## 5. 域名资产 (5)
| 端点 | 说明 |
|------|------|
| `GET /api/asset_domain/` | 域名资产列表 |
| `POST /api/asset_domain/delete/` | 删除域名资产 |
| `GET /api/asset_domain/export/` | 导出域名资产 |
| `GET /api/domain/` | 域名列表 |
| `GET /api/domain/export/` | 导出域名 |

## 6. IP 资产 (6)
| 端点 | 说明 |
|------|------|
| `GET /api/asset_ip/` | IP资产列表 |
| `POST /api/asset_ip/delete/` | 删除IP资产 |
| `GET /api/asset_ip/export/` | 导出IP资产 |
| `GET /api/asset_ip/export_domain/` | 导出IP关联域名 |
| `GET /api/asset_ip/export_ip/` | 导出IP |
| `GET /api/ip/export/` | 导出IP |

## 7. 站点资产 (12)
| 端点 | 说明 |
|------|------|
| `GET /api/asset_site/` | 站点资产列表 |
| `POST /api/asset_site/add_tag/` | 站点添加标签 |
| `POST /api/asset_site/delete/` | 删除站点资产 |
| `POST /api/asset_site/delete_tag/` | 站点删除标签 |
| `GET /api/asset_site/export/` | 导出站点资产 |
| `POST /api/asset_site/save_result_set/` | 保存站点结果集 |
| `GET /api/site/` | 站点列表 |
| `POST /api/site/add_tag/` | 站点添加标签 |
| `POST /api/site/delete/` | 删除站点 |
| `POST /api/site/delete_tag/` | 站点删除标签 |
| `POST /api/site/save_result_set/` | 保存站点结果集 |

## 8. 资产范围 (3)
| 端点 | 说明 |
|------|------|
| `GET /api/asset_scope/` | 资产范围列表 |
| `POST /api/asset_scope/add/` | 添加资产范围 |
| `POST /api/asset_scope/delete/` | 删除资产范围 |

## 9. Web 信息 (3)
| 端点 | 说明 |
|------|------|
| `GET /api/asset_wih/` | Web信息列表 |
| `POST /api/asset_wih/delete/` | 删除Web信息 |
| `GET /api/asset_wih/export/` | 导出Web信息 |

## 10. 指纹识别 (4)
| 端点 | 说明 |
|------|------|
| `POST /api/fingerprint/upload/` | 上传指纹 |
| `POST /api/fingerprint/delete/` | 删除指纹 |
| `GET /api/fingerprint/export/` | 导出指纹 |
| `POST /api/fingerprint/upload/` | 上传指纹 |

## 11. POC 管理 (3)
| 端点 | 说明 |
|------|------|
| `GET /api/poc/` | POC列表 |
| `POST /api/poc/delete/` | 删除POC |
| `POST /api/poc/sync/` | 同步POC |

## 12. Nuclei 结果 (3)
| 端点 | 说明 |
|------|------|
| `/api/npoc_service/` | NPOC服务 |
| `GET /api/nuclei_result/` | nuclei结果列表 |
| `POST /api/nuclei_result/delete/` | 删除nuclei结果 |

## 13. GitHub 任务 (4)
| 端点 | 说明 |
|------|------|
| `GET /api/github_task/` | GitHub任务列表 |
| `POST /api/github_task/delete/` | 删除GitHub任务 |
| `POST /api/github_task/stop/` | 停止GitHub任务 |
| `GET /api/github_result/` | GitHub结果 |

## 14. GitHub 调度 (5)
| 端点 | 说明 |
|------|------|
| `GET /api/github_scheduler/` | GitHub调度列表 |
| `POST /api/github_scheduler/delete/` | 删除GitHub调度 |
| `POST /api/github_scheduler/recover/` | 恢复GitHub调度 |
| `POST /api/github_scheduler/stop/` | 停止GitHub调度 |
| `POST /api/github_scheduler/update/` | 更新GitHub调度 |

## 15. GitHub 监控 (1)
| 端点 | 说明 |
|------|------|
| `GET /api/github_monitor_result/` | GitHub监控结果 |

## 16. 资产监控 (2)
| 端点 | 说明 |
|------|------|
| `POST /api/scheduler/add/` | 添加监控调度 |
| `POST /api/scheduler/delete/` | 删除监控调度 |

## 17. 批量导出 (11)
| 端点 | 说明 |
|------|------|
| `/api/batch_export/asset_domain/` | 批量导出域名资产 |
| `/api/batch_export/asset_ip/` | 批量导出IP资产 |
| `/api/batch_export/asset_site/` | 批量导出站点资产 |
| `/api/batch_export/asset_wih/` | 批量导出Web信息 |
| `/api/batch_export/cip/` | 批量导出CIP |
| `/api/batch_export/domain/` | 批量导出域名 |
| `/api/batch_export/ip/` | 批量导出IP |
| `/api/batch_export/ip_port/` | 批量导出IP端口 |
| `/api/batch_export/site/` | 批量导出站点 |
| `/api/batch_export/url/` | 批量导出URL |
| `/api/batch_export/wih/` | 批量导出Web信息 |

## 18. 数据导出 (3)
| 端点 | 说明 |
|------|------|
| `/api/cip/export/` | 导出CIP |
| `/api/api/export/` | API导出 |
| `/api/export/` | 数据导出 |

---

## 前端路由映射

| 前端路由 | 对应功能 |
|----------|----------|
| `/login` | 登录页 |
| `/taskList` | 任务列表 |
| `/taskList/taskDetail` | 任务详情 |
| `/search` | 资产搜索 |
| `/tagManagement` | 标签管理 |
| `/groupAssetsManagement` | 分组资产管理 |
| `/groupAssetsManagement/groupAssetsDetail` | 分组资产详情 |
| `/pocList` | POC列表 |
| `/policy` | 策略管理 |
| `/policyDetail` | 策略详情 |
| `/assetsMonitor` | 资产监控 |
| `/planningTasks` | 计划任务 |
| `/GitHubTasks` | GitHub任务 |
| `/GitHubMonitor` | GitHub监控 |
