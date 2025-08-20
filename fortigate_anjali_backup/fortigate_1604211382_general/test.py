import requests
import urllib3
import json

 

# requests.packages.urllib3.disable_warnings()

 

fortigate_host = '172.16.88.17'
fortigate_user = 'admin'
fortigate_pass = 'P@ssw0rd'

session       = requests.session()


response      = session.post('https://' + str(fortigate_host) + '/logincheck?username='+str(fortigate_user)+'&secretkey='+str(fortigate_pass)+'&ajax=1',headers={'Content-Type': 'application/json'},verify=False, timeout=10)
print(response)
# vdom_response = session.get('https://'+str(fortigate_host)+'/api/v2/log/disk/event/vpn?filter=subtype=="vpn"&filter=_metadata.timestamp>="1672040773"',verify=False, timeout=10)
vdom_response = session.get('https://'+str(fortigate_host)+'/api/v2/log/disk/event/vpn?start=0&rows=500&filter=subtype==%22vpn%22&filter=_metadata.timestamp>="1671964857000"&extra=country_id&extra=reverse_lookup&serial_no=FGVMEV4YAW6TDX58&vdom=root',verify=False, timeout=10)

print(vdom_response.content)
exit()
if vdom_response.status_code == 200:
    result = vdom_response.content
    res = json.loads(result)['results']
    
    if res[0]["_metadata"]["timestamp"]>="1672036001000":
        print(res)
    



# import requests
# import urllib3

 

# requests.packages.urllib3.disable_warnings()

 
# fortigate_host = 'https://172.16.88.17'
# fortigate_user = 'admin'
# fortigate_pass = 'P@ssw0rd'
 

# output = open('/opt/linkshadow/dashboard/leo/plugins/installed/fortigate_1604211382_general/raw_log', 'w')

 

# login_url = 'https://172.16.88.17/logincheck'
# login_payload = {'username': fortigate_user, 'secretkey': fortigate_pass}

 

# r = requests.post(login_url, data=login_payload, verify=False)
# cookiejar = r.cookies

 

# r = requests.get('https://172.16.88.17/p/logs/vpn_events/raw/?filter=[]', cookies=cookiejar, verify=False)

# print(r.content)

# output.write(r.content)
# output.close()
# ###########################################
