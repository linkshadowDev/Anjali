import json
from datetime import datetime, timedelta
import os
import sys
import sqlite3
sys.path.insert(0, '/opt/linkprocess/')
from module_v3.lib.services import Services as LSServices
from module_v3.logging.logservice import log_service as logService, log_service_timed as logServiceTimed
logger_t = logServiceTimed()

from operator import itemgetter

import dateutil
from dateutil.parser import parse


PLUGIN_NAME='kaspersky_endpoint_1667895160'
    
def lastCommunicatedtime():
    
    results_list =[]
    db = '/data/datastore/sqlite3/plugins/'+str(PLUGIN_NAME)+'/kaspersky_asset_info.db3'
    if os.path.exists(db):

        conn = sqlite3.connect(db)
        c = conn.cursor()
        query1 = "select Host_display_name, last_updated_hostinfo_time ,source_ip,last_seen from kaspersky_asset_info where Host_display_name != '' order by Host_display_name desc limit 10 "               
        results = c.execute(query1).fetchall()
        # return results
        conn.commit()
        conn.close()
        
        for data in results:
            results_dict = {}
            results_dict['Agent'] = data[0]
            results_dict['LastUpdated'] = data[1]
            results_dict['Ip'] = data[2]
            currenttime = datetime.now().strftime('%s')
            currenttime = datetime.fromtimestamp(int(currenttime))
            if data[3] != '':
                lastCommunicatedTime = dateutil.parser.parse(data[3]).strftime('%s')
                lastCommunicatedTime = datetime.fromtimestamp(int(lastCommunicatedTime))
                lastCommunicationTime = currenttime - lastCommunicatedTime
                results_dict['NotSeenSince'] = lastCommunicationTime.days
            else:
                results_dict['NotSeenSince'] = 'Not Available'
            results_list.append(results_dict)
        
    res = newlist = sorted(results_list, key=itemgetter('NotSeenSince'), reverse=True)
    
    return res


def create_query(full_db_path, time, argData=None):
    output = lastCommunicatedtime()
    # raise ValueError(output)
    print(output)
    return output

def create_query_new(full_db_path, time, argData=None):
    
    output = lastCommunicatedtime()[:10]
       
    data_dict = {}
    lastCommunicatedtime_count = []
    for index, row in enumerate(output):
        print (index,row)
        
        dataTuple_0 = {}
        dataTuple_0['Agent'] = row['Agent']
        dataTuple_0['LastUpdated'] = row['LastUpdated']
        dataTuple_0['Ip'] = str(row['Ip'])
        dataTuple_0['NotSeenSince'] = str(row['NotSeenSince'])
        
        data_tuple = (json.dumps(dataTuple_0),'')
        lastCommunicatedtime_count.append(data_tuple)
        
    data_dict['data'] = lastCommunicatedtime_count

    print (data_dict)
    return data_dict
if __name__ == "__main__":
    create_query_new('', "24")
    # httpEvents()