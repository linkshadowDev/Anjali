import json
from datetime import datetime, timedelta
import os
import sys
import sqlite3
sys.path.insert(0, '/opt/linkprocess/')




from operator import itemgetter

# sys.path.insert(0, '/opt/linkshadow/dashboard/leo/plugins/installed/trend_micro_deep_security_1643704059_general/')
# import main


PLUGIN_NAME='kaspersky_endpoint_1667895160'


def os_kernel_version():
    results_dict = {}
    db = '/data/datastore/sqlite3/plugins/'+str(PLUGIN_NAME)+'/kaspersky_asset_info.db3'
    if os.path.exists(db):
        conn = sqlite3.connect(db)
        c = conn.cursor()
        query1 = "select os_name ,count(Host_display_name) as count from kaspersky_asset_info where os_name != '' GROUP by os_name order by count desc limit 10;" 
        results = c.execute(query1).fetchall()
        # raise ValueError(dict(results))
        conn.commit()
        conn.close()
        # print(dict(results))
        return dict(results)
    else:
        return {"status":"error","msg":"Error"}
   

def create_query(full_db_path, time, argData=None):
    output = os_kernel_version()
    if output:
        final_output = []
        for k, v in output.items():
            final_output.append({'label': k, 'name': k, 'count': v})
            # print (final_output)
    else:
        return {'message': "No data available"}
    return final_output


if __name__ == "__main__":
    create_query('', "24")
    # create_query_new('', "24")
    # httpEvents()