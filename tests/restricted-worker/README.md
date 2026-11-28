# 受限工作程序元件測試

此測試只建立無副作用的本機測試程序與短暫標記檔，不操作網路設定。於專案工作區根目錄執行：

```powershell
dotnet run --project tests/restricted-worker/check.csproj
```

測試程式直接引用 `Backend/RestrictedWorker.cs`。需 Windows 與 .NET 10 SDK。內容測試正常退出碼、程式不存在時的失敗清理、命令列參數的空白／引號／反斜線／Unicode，以及逾時後測試父子程序的結束和工作物件活動程序數。

這是獨立元件，沒有接入看門狗、設定修改或原始設定還原流程。它不是安全沙箱；Windows Job 不涵蓋 WMI 建立的脫離程序，也不保證其他服務或核心的非同步工作已停止。`CleanupVerified` 僅表示本元件觀察到 Job 終止和活動程序歸零，不能視為網路變更或還原安全的證明。計時從工作程序恢復後開始，建立程序和清理時間另計。這些測試沒有驗證建立呼叫期間父程序崩潰、所有 handle 持有情況、系統重新開機或實際網路操作。現行同一使用者／SYSTEM 的 DACL 並非對惡意同帳號程序的完整隔離。
