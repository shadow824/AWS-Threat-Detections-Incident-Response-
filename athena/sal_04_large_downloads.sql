-- Possible exfiltration: more than 50 MB downloaded by one source
-- (tuned in lab: 100 MB with ">" missed an exact 100 MB download)
SELECT remoteip, requester, bucket_name,
       count(*) AS get_requests,
       round(sum(bytessent) / 1048576.0, 1) AS mb_downloaded
FROM s3_access_logs
WHERE operation LIKE 'REST.GET.OBJECT%'
  AND httpstatus IN ('200', '206')
GROUP BY remoteip, requester, bucket_name
HAVING sum(bytessent) >= 52428800
ORDER BY mb_downloaded DESC
