param([string], [string])
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
 = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
 = [xml].GetXml()
 = .GetElementsByTagName('text')
[0].AppendChild(.CreateTextNode()) | Out-Null
[1].AppendChild(.CreateTextNode()) | Out-Null
 = [Windows.UI.Notifications.ToastNotification]::new()
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Server Status Monitor').Show()
