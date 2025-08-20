import json
from datetime import datetime, timedelta
import os
import sys
import sqlite3
sys.path.insert(0, '/opt/linkprocess/')


PLUGIN_NAME='kaspersky_endpoint_1667895160'
    
def lastCommunicatedtime():
    db = '/data/datastore/sqlite3/plugins/'+str(PLUGIN_NAME)+'/kaspersky_asset_info.db3'
    if os.path.exists(db):

        conn = sqlite3.connect(db)
        c = conn.cursor()
        query1 = "select host_display_name,DLP_status_str,collaboration_servers_protection_status_str,email_anti_virus_status_str,EDR_status_str from kaspersky_asset_info where host_display_name != '' order by host_display_name desc limit 10 "               
        results = c.execute(query1).fetchall()
        return results
    else:
        return {"status":"error","msg":"Error"}

def create_query(full_db_path, time, argData=None):
    output = lastCommunicatedtime()
    # raise ValueError(output)
    print(output)
    return output


if __name__ == "__main__":
    create_query('', "24")
    # httpEvents()