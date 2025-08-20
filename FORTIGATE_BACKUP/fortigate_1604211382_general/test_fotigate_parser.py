import json
import re

keys = set()
parsed_list = []
def process_device_log(raw_fortigate_log):
    print("entered")

    for raw_single_fortigate_log in raw_fortigate_log:
        full_raw_log = raw_fortigate_log
        raw_log = re.findall(r'rawdata=".*',raw_single_fortigate_log)
        print(raw_log)
        if(len(raw_log) > 0):
            raw_log  = raw_log[0]
            raw_log_split = raw_log.split("rawdata=")
            raw_log_mssg = raw_log_split[1]
        else:
            raw_log  = raw_log_split = raw_log_mssg = ''
        print(raw_log_mssg)    
    
        # raw_parse_log= re.sub(r'rawdata\=\".*', '',raw_single_fortigate_log) # remove RawLog from full log
        # raw_forti_log = re.sub(r'<[^>]*>', '', raw_parse_log)# remove<no> from log
        # print(raw_forti_log)
        # try:
        #     parsed_Dict = {}
        #     parsed_data = re.findall(r'([^\s=]+)=(\"([^\"]*)\"|(\S+))', raw_forti_log)
        #     for tup in parsed_data:
        #         key = tup[0]
        #         keys.add(key)
        #         count = 3
        #         while True:
        #             values = tup[count]
        #             if len(values) == 0:
        #                 count -= 1
        #                 values = tup[count]
                        
        #             break   
        #         parsed_Dict[key] = values 
        #         # print(parsed_data)
        #     parsed_list.append(parsed_Dict)
        #     # with open("/opt/linkshadow/dashboard/leo/plugins/installed/fortigate_1604211382_general/test_Data.txt","a") as file:
        #     #     file.write("\n")
        #     #     file.write(json.dumps(parsed_list))
        # except Exception as e:
        #     print(json.dumps(e))
        #     # print(raw_single_fortigate_log)
            
        #     with open("/opt/linkshadow/dashboard/leo/plugins/installed/fortigate_1604211382_general/exception.txt","a") as file:
        #         file.write("\n")
        #         file.write(json.dumps(e))
        #     pass