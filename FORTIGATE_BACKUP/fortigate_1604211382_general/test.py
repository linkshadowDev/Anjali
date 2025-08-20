# import requests
# import urllib3
import json

 

# # requests.packages.urllib3.disable_warnings()

 

# fortigate_host = '172.16.88.17'
# fortigate_user = 'admin'
# fortigate_pass = 'P@ssw0rd'

# session       = requests.session()


# response      = session.post('https://' + str(fortigate_host) + '/logincheck?username='+str(fortigate_user)+'&secretkey='+str(fortigate_pass)+'&ajax=1',headers={'Content-Type': 'application/json'},verify=False, timeout=10)
# print(response)
# # vdom_response = session.get('https://'+str(fortigate_host)+'/api/v2/log/disk/event/vpn?filter=subtype=="vpn"&filter=_metadata.timestamp>="1672040773"',verify=False, timeout=10)
# vdom_response = session.get('https://'+str(fortigate_host)+'/api/v2/log/disk/event/vpn?start=0&rows=500&filter=subtype==%22vpn%22&filter=_metadata.timestamp>="1671964857000"&extra=country_id&extra=reverse_lookup&serial_no=FGVMEV4YAW6TDX58&vdom=root',verify=False, timeout=10)

# print(vdom_response.content)
# exit()
# if vdom_response.status_code == 200:
#     result = vdom_response.content
#     res = json.loads(result)['results']
    
#     if res[0]["_metadata"]["timestamp"]>="1672036001000":
#         print(res)
    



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

keys = ['dstip','vd', 'app', 'direction', 'rawdataid', 'date', 'srcintfrole', 'dstintfrole', 'apprisk', 'tz', 'service', 'proto', 'eventtype', 'devid', 'time', 'msg' ,'dstport', 'type', 'eventtime', 'incidentserialno', 'devname', 'sessionid', 'dstintf', 'srcintf','srcip', 'level', 'appcat','srcport', 'logid', 'subtype', 'appid','action', 'hostname', 'policyid']
import re
import sqlite3
dict_data = {}
db = '/opt/linkshadow/dashboard/leo/plugins/installed/fortigate_1604211382_general/Syslog-Samples.db3'
conn = sqlite3.connect(db)
c = conn.cursor()
# columnsQuery = c.execute("pragma table_info('Syslog-Samples')")
# columnInfos  = columnsQuery.fetchall()
query     = 'SELECT "raw_message" FROM sample_logs ;'
data      = c.execute(query).fetchall()
all_rawmessage = []
if len(data) >= 1:
    for row_ in data: 
        print(row_[0])
        raw_log = re.findall(r'(.*?devname=\"(.*?)\"\s+devid=\".*?\".*?type="(\S+)"\s+subtype=\"(\S+)\"\s+level=\"(\S+)\".*?srcip=(?<srcip>.*?)\s+srcport=(?<sport>\d+).*?dstip=(?<dstip>.*?)\s+dstport=(?<dstport>\d+).*?action=\"(?<action>.*?)\"\s+', row_[0])
        print(raw_log)
        # raw_initial_parse_log = re.sub(r'url=(".*?"|\S+)',"", row_[0])# remove urlLog from full log
        # raw_parse_log= re.sub(r'rawdata\=\".*', '',str(raw_initial_parse_log)) # remove RawLog from full log
        # raw_forti_log = re.sub(r'<[^>]*>', '', str(raw_parse_log))# remove<no:> from log
        # if "waninfo" in row_[0]:
        #     # based on category classify logs and parse it 
        #     parsed_data = dict(re.findall(r'([^\s=]+)=(\"([^\"]*)\"|(\S+))', row_[0]))
        #     print(parsed_data)
            
        # else :
        #     parsed_data = dict(re.findall(r'(\S+)=(".*?"|\S+)', row_[0]))
        #     print(parsed_data)
            
        
        # all_rawmessage.append(parsed_data)
        # parse1= re.sub(r'<[^>]*>', '', str(row_))
        # raw_initial_parse_log = re.sub(r'url=(".*?"|\S+)',"", str(parse1))# remove urlLog from full log
        # raw_parse_log= re.sub(r'rawdata\=\".*', '',str(raw_initial_parse_log)) # remove RawLog from full log
        # raw_forti_log = re.sub(r'<[^>]*>', '', str(raw_parse_log))# remove<no> from log
        # parsed_data = dict(re.findall(r'(\S+)=(".*?"|\S+)', str(raw_forti_log)))
        # all_rawmessage.append(parsed_data)
        # print(parsed_data.keys())
        # print(parsed_data)
        




        # exit()
        # raw = str(row_)
        # parsed_data = dict(re.findall(r'(\S+)=(".*?"|\S+)', raw))
        # print(parsed_data)
        # values = [j_ for j_ in row_]
        # dict_  = dict(zip(mac_key,values))
        # dict_data.append(dict_)

conn.commit()
conn.close()
# print (all_rawmessage)
# with open('/opt/linkshadow/dashboard/leo/plugins/installed/fortigate_1604211382_general/all_rawmessage.json', 'w+') as myfile:
#     myfile.write(json.dumps(all_rawmessage))
# res = list(set(val for dic in all_rawmessage for val in dic.keys()))
# print(res)

